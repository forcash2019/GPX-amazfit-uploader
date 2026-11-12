"""
Передача файлов на часы Zepp OS (endpoint 0x000D), только загрузка на часы.

Порт Gadgetbridge ZeppOsFileTransferService / ZeppOsFileTransferV2 / ZeppOsFileTransferV3 (AGPLv3).

  v1/v2: и команды, и данные идут через "chunked"-канал, endpoint 0x000D.
  v3   : команды по endpoint 0x000D, а данные пишутся в отдельную характеристику
         (FILE_TRANSFER_V3_SEND), подтверждения приходят уведомлением оттуда же.

Класс не знает про Bluetooth: ему передают две функции отправки
(send_endpoint и write_v3) и вызывают on_payload / on_v3_notify по входящим данным.
"""
import logging
import struct
import zlib
from typing import Callable, Dict, List, Optional

log = logging.getLogger("zepp.ft")

ENDPOINT = 0x000D

CMD_CAPS_REQ, CMD_CAPS_RESP = 0x01, 0x02
CMD_XFER_REQ, CMD_XFER_RESP = 0x03, 0x04
CMD_DATA_SEND, CMD_DATA_ACK = 0x10, 0x11          # v1/v2
CMD_V3_SEND, CMD_V3_ACK = 0x12, 0x13              # v3

FLAG_FIRST, FLAG_LAST = 0x01, 0x02


class TransferError(Exception):
    pass


class _Request:
    def __init__(self, url, filename, data, on_progress, on_done):
        self.url, self.filename, self.data = url, filename, data
        self.crc32 = zlib.crc32(data) & 0xFFFFFFFF
        self.on_progress, self.on_done = on_progress, on_done
        self.progress = 0          # сколько байт уже отправлено
        self.index = 0             # номер следующего куска (0..255 по кругу)


class FileTransfer:
    def __init__(self,
                 send_endpoint: Callable[[bytes], None],
                 write_v3: Optional[Callable[[bytes], None]] = None,
                 get_mtu: Callable[[], int] = lambda: 23):
        self._send = send_endpoint
        self._write_v3 = write_v3
        self._get_mtu = get_mtu

        self.version: Optional[int] = None
        self.chunk_size = 0
        self.compressed_chunk_size = 0
        self.services: List[str] = []
        self.on_capabilities: Optional[Callable[[], None]] = None

        self._sessions: Dict[int, _Request] = {}     # v1/v2
        self._cur: Optional[_Request] = None         # v3: одна загрузка за раз
        self._cur_session = -1
        self._next_session = 0

    # ------------------------------------------------------------------ caps
    def request_capabilities(self):
        self._send(bytes([CMD_CAPS_REQ]))

    def _on_caps(self, p: bytes):
        self.version = p[1]
        self.chunk_size = struct.unpack_from("<H", p, 2)[0]
        self.services = []
        if self.version >= 3:
            self.compressed_chunk_size = struct.unpack_from("<I", p, 4)[0]
            n = struct.unpack_from("<H", p, 8)[0]
            pos = 10
            for _ in range(n):
                end = p.find(b"\x00", pos)
                if end < 0:
                    break
                self.services.append(p[pos:end].decode("utf-8", "replace"))
                pos = end + 1
        log.info("file transfer: version=%s chunk=%s compressedChunk=%s services=%s",
                 self.version, self.chunk_size, self.compressed_chunk_size, self.services)
        if self.on_capabilities:
            self.on_capabilities()

    # ---------------------------------------------------------------- upload
    def upload(self, url: str, filename: str, data: bytes,
               on_progress: Optional[Callable[[int], None]] = None,
               on_done: Optional[Callable[[bool, Optional[str]], None]] = None):
        if self.version is None:
            raise TransferError("Часы ещё не сообщили возможности file transfer")
        if self.chunk_size <= 0:
            raise TransferError("Часы сообщили нулевой размер куска")
        req = _Request(url, filename, bytes(data), on_progress, on_done)
        head = url.encode("utf-8") + b"\x00" + filename.encode("utf-8") + b"\x00"
        sizes = struct.pack("<II", len(req.data), req.crc32)

        if self.version >= 3:
            if self._write_v3 is None:
                raise TransferError("Для file transfer v3 не задана характеристика данных")
            if self._cur is not None:
                raise TransferError("Предыдущая загрузка ещё не завершена")
            session = self._next_session
            self._next_session = (self._next_session + 1) & 0xFF
            # cmd, session, url\0, filename\0, len, crc32, compressed(0), 0
            payload = bytes([CMD_XFER_REQ, session]) + head + sizes + bytes([0, 0])
            self._cur, self._cur_session = req, session
        else:
            session = 0
            while session in self._sessions:
                session += 1
            payload = bytes([CMD_XFER_REQ, session]) + head + sizes
            self._sessions[session] = req

        log.info("upload %s (%d bytes, crc32=%08x), session=%d", filename, len(req.data), req.crc32, session)
        self._send(payload)

    # -------------------------------------------------------------- incoming
    def on_payload(self, p: bytes):
        """Данные с endpoint 0x000D."""
        if not p:
            return
        cmd = p[0]
        if cmd == CMD_CAPS_RESP:
            self._on_caps(p)
        elif cmd == CMD_XFER_RESP:
            self._on_xfer_resp(p)
        elif cmd == CMD_DATA_ACK and (self.version or 0) < 3:
            self._on_ack_v2(p)
        else:
            log.warning("неожиданная команда file transfer 0x%02x: %s", cmd, p.hex())

    def on_v3_notify(self, value: bytes):
        """Уведомление с характеристики FILE_TRANSFER_V3_SEND (подтверждение куска)."""
        if not value or value[0] != CMD_V3_ACK:
            log.warning("v3: ожидался ack, пришло %s", value.hex())
            return
        req = self._cur
        if req is None:
            log.warning("v3: ack без активной загрузки")
            return
        status, chunk_index = value[1], value[2]
        log.debug("v3 ack: status=%d chunkIndex=%d", status, chunk_index)
        if status != 0:
            self._finish(self._cur_session, False, f"часы вернули статус {status}")
            return
        # В Gadgetbridge тут сравнение без маски (ломается после 256 кусков) - мы сравниваем по модулю 256
        if ((req.index - 1) & 0xFF) != chunk_index:
            self._finish(self._cur_session, False,
                         f"ack на неожиданный кусок {chunk_index}, ждали {(req.index - 1) & 0xFF}")
            return
        self._send_next(self._cur_session)

    # --------------------------------------------------------------- internal
    def _request_for(self, session) -> Optional[_Request]:
        if (self.version or 0) >= 3:
            return self._cur if session == self._cur_session else None
        return self._sessions.get(session)

    def _on_xfer_resp(self, p: bytes):
        session, status = p[1], p[2]
        existing = struct.unpack_from("<I", p, 3)[0]
        log.info("часы приняли запрос: session=%d status=%d existingProgress=%d", session, status, existing)
        req = self._request_for(session)
        if req is None:
            log.error("нет запроса для session=%d", session)
            return
        if status != 0:
            self._finish(session, False, f"часы отклонили запрос, статус {status}")
            return
        if existing:
            req.progress = existing
        self._send_next(session)

    def _on_ack_v2(self, p: bytes):
        session, status = p[1], p[2]
        log.debug("v2 ack: session=%d status=%d", session, status)
        if status != 0:
            self._finish(session, False, f"часы вернули статус {status}")
            return
        self._send_next(session)

    def _send_next(self, session: int):
        req = self._request_for(session)
        if req is None:
            log.error("нет запроса для session=%d", session)
            return
        if req.progress >= len(req.data):
            log.info("отправка %s завершена", req.filename)
            self._finish(session, True)
            return
        if (self.version or 0) >= 3:
            self._write_chunk_v3(req)
        else:
            self._write_chunk_v2(session, req)

    def _flags(self, req: _Request) -> int:
        flags = 0
        if req.progress == 0:
            flags |= FLAG_FIRST
        if req.progress + self.chunk_size >= len(req.data):
            flags |= FLAG_LAST
        return flags

    def _advance(self, req: _Request, n: int):
        req.progress += n
        req.index = (req.index + 1) & 0xFF
        if req.on_progress:
            req.on_progress(req.progress)

    def _write_chunk_v2(self, session: int, req: _Request):
        chunk = req.data[req.progress:req.progress + self.chunk_size]
        flags = self._flags(req)
        buf = bytearray([CMD_DATA_SEND, flags, session, req.index])
        if flags & FLAG_FIRST:
            buf += b"\x00\x00\x00\x00"
        buf += struct.pack("<H", len(chunk)) + chunk
        # Gadgetbridge отправляет весь заранее выделенный буфер (10 + chunk_size байт),
        # т.е. с нулевым хвостом. Повторяем это байт-в-байт.
        buf += b"\x00" * max(0, 10 + self.chunk_size - len(buf))
        self._advance(req, len(chunk))
        self._send(bytes(buf))

    def _write_chunk_v3(self, req: _Request):
        chunk = req.data[req.progress:req.progress + self.chunk_size]
        flags = self._flags(req)
        payload = bytes([CMD_V3_SEND, flags, req.index]) + struct.pack("<H", len(chunk)) + chunk
        part = max(20, self._get_mtu() - 3)           # calcMaxWriteChunk(mtu) = mtu - 3
        self._advance(req, len(chunk))
        for i in range(0, len(payload), part):
            self._write_v3(payload[i:i + part])

    def _finish(self, session: int, ok: bool, reason: Optional[str] = None):
        if (self.version or 0) >= 3:
            req, self._cur, self._cur_session = self._cur, None, -1
        else:
            req = self._sessions.pop(session, None)
        if not ok:
            log.error("загрузка не удалась: %s", reason)
        if req is not None and req.on_done:
            req.on_done(ok, reason)
