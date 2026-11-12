"""Проверка слоя передачи файлов (v2 и v3) на эмуляторе часов."""
import struct, zlib
from zepp.filetransfer import FileTransfer, CMD_CAPS_REQ, CMD_XFER_REQ, FLAG_FIRST, FLAG_LAST


class FakeFtWatch:
    """Принимает байты от телефона, отдаёт байты, которыми ответили бы часы. Транспорта тут нет."""

    def __init__(self, version, chunk_size, services=("sport",), xfer_status=0, ack_status=0):
        self.version, self.chunk_size, self.services = version, chunk_size, services
        self.xfer_status, self.ack_status = xfer_status, ack_status
        self.received = {}                 # filename -> (url, bytes)
        self._buf = bytearray()
        self._v3buf = bytearray()
        self._req = None
        self._expect_index = 0

    # --- endpoint 0x000D: возвращает список ответов на этом же endpoint
    def on_endpoint(self, p):
        cmd = p[0]
        if cmd == CMD_CAPS_REQ:
            r = bytes([0x02, self.version]) + struct.pack("<H", self.chunk_size)
            if self.version >= 3:
                r += struct.pack("<IH", 0, len(self.services))
                for s in self.services:
                    r += s.encode() + b"\0"
                r += b"\0\0\0"
            return [r]
        if cmd == CMD_XFER_REQ:
            session = p[1]
            url_end = p.index(0, 2)
            name_end = p.index(0, url_end + 1)
            url, name = p[2:url_end].decode(), p[url_end + 1:name_end].decode()
            length, crc = struct.unpack_from("<II", p, name_end + 1)
            if self.version >= 3:
                assert p[name_end + 9] == 0 and p[name_end + 10] == 0 and len(p) == name_end + 11  # compressed=0, 0
            else:
                assert len(p) == name_end + 9
            self._req = dict(session=session, url=url, name=name, length=length, crc=crc)
            self._buf.clear(); self._expect_index = 0
            return [bytes([0x04, session, self.xfer_status]) + struct.pack("<I", 0)]
        if cmd == 0x10:                    # v2: данные
            flags, session, index = p[1], p[2], p[3]
            pos = 4
            first, last = bool(flags & FLAG_FIRST), bool(flags & FLAG_LAST)
            if first:
                assert p[pos:pos + 4] == b"\0\0\0\0"; pos += 4
            size = struct.unpack_from("<H", p, pos)[0]; pos += 2
            assert index == self._expect_index & 0xFF and first == (self._expect_index == 0)
            self._expect_index += 1
            self._buf += p[pos:pos + size]
            if last:
                self._complete()
            return [bytes([0x11, session, self.ack_status])]
        raise AssertionError(f"неожиданная команда {p.hex()}")

    # --- v3: запись в характеристику данных, возвращает уведомления
    def on_v3_write(self, part):
        out = []
        self._v3buf += part
        while len(self._v3buf) >= 5:
            flags, index = self._v3buf[1], self._v3buf[2]
            size = struct.unpack_from("<H", self._v3buf, 3)[0]
            if len(self._v3buf) < 5 + size:
                break
            assert self._v3buf[0] == 0x12
            first, last = bool(flags & FLAG_FIRST), bool(flags & FLAG_LAST)
            assert index == self._expect_index & 0xFF and first == (self._expect_index == 0)
            self._expect_index += 1
            self._buf += self._v3buf[5:5 + size]
            del self._v3buf[:5 + size]
            if last:
                self._complete()
            out.append(bytes([0x13, self.ack_status, index, 0x01]))
        return out

    def _complete(self):
        r = self._req
        assert len(self._buf) == r["length"], (len(self._buf), r["length"])
        assert zlib.crc32(bytes(self._buf)) & 0xFFFFFFFF == r["crc"]
        self.received[r["name"]] = (r["url"], bytes(self._buf))


def run(version, data, chunk_size, mtu=247, **kw):
    watch = FakeFtWatch(version, chunk_size, **kw)
    inbox, result, progress, v3_writes = [], {}, [], []
    ft = None

    def send_endpoint(p):
        inbox.append(("ep", p))

    def write_v3(part):
        v3_writes.append(len(part)); inbox.append(("v3", part))

    ft = FileTransfer(send_endpoint, write_v3 if version >= 3 else None, lambda: mtu)
    ft.request_capabilities()
    pump(ft, watch, inbox)
    assert ft.version == version and ft.chunk_size == chunk_size
    ft.upload("sport://file_transfer?appId=7073283073&params={}", "track_1.dat", data,
              progress.append, lambda ok, why: result.update(ok=ok, why=why))
    pump(ft, watch, inbox)
    return ft, watch, result, progress, v3_writes


def pump(ft, watch, inbox):
    while inbox:
        kind, payload = inbox.pop(0)
        if kind == "ep":
            for r in watch.on_endpoint(payload):
                ft.on_payload(r)
        else:
            for n in watch.on_v3_write(payload):
                ft.on_v3_notify(n)


if __name__ == "__main__":
    DATA = bytes((i * 7 + 3) & 0xFF for i in range(5000))

    # v2: обычный случай
    ft, w, res, prog, _ = run(2, DATA, chunk_size=200)
    assert res["ok"] and w.received["track_1.dat"][1] == DATA and prog[-1] == len(DATA)
    assert w.received["track_1.dat"][0] == "sport://file_transfer?appId=7073283073&params={}"

    # v2 и v1 с кусками, не кратными размеру файла, и счётчик кусков > 256 (проверка переполнения индекса)
    for ver in (1, 2):
        ft, w, res, prog, _ = run(ver, DATA, chunk_size=16)
        assert res["ok"] and w.received["track_1.dat"][1] == DATA

    # v3: куски режутся на части по MTU-3 (MTU 23 -> по 20 байт), > 256 кусков
    ft, w, res, prog, writes = run(3, DATA, chunk_size=64, mtu=23)
    assert res["ok"] and w.received["track_1.dat"][1] == DATA and max(writes) <= 20
    assert ft.services == ["sport"]
    ft, w, res, prog, writes = run(3, DATA, chunk_size=16, mtu=247)      # 313 кусков > 256
    assert res["ok"] and w.received["track_1.dat"][1] == DATA

    # файл ровно в один кусок и ровно кратный размеру куска
    for n in (1, 64, 128):
        ft, w, res, *_ = run(3, DATA[:n], chunk_size=64)
        assert res["ok"] and w.received["track_1.dat"][1] == DATA[:n], n
        ft, w, res, *_ = run(2, DATA[:n], chunk_size=64)
        assert res["ok"] and w.received["track_1.dat"][1] == DATA[:n], n

    # ошибки: часы отклонили запрос / вернули плохой статус на данные
    for ver in (2, 3):
        ft, w, res, *_ = run(ver, DATA, chunk_size=64, xfer_status=1)
        assert res["ok"] is False and "статус 1" in res["why"]
        ft, w, res, *_ = run(ver, DATA, chunk_size=64, ack_status=2)
        assert res["ok"] is False and "статус 2" in res["why"]
    print("test_filetransfer OK (v1, v2, v3)")
