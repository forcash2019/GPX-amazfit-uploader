"""Huami 2021 "chunked" framing (Huami2021ChunkedEncoder/Decoder), extended-flags variant."""
import struct
import zlib
from typing import Callable, Optional
from Crypto.Cipher import AES

FLAG_FIRST, FLAG_LAST, FLAG_ACK, FLAG_ENCRYPTED = 0x01, 0x02, 0x04, 0x08


def _aes_ecb(key: bytes):
    return AES.new(key, AES.MODE_ECB)


class ChunkEncoder:
    def __init__(self, mtu: int = 23):
        self.mtu = mtu
        self.handle = 0
        self.seq = 0
        self.session_key: Optional[bytes] = None

    def reset(self):
        self.handle = 0
        self.seq = 0

    def set_encryption(self, seq: int, session_key: bytes):
        self.seq, self.session_key = seq & 0xFFFFFFFF, session_key

    def encode(self, endpoint: int, data: bytes, encrypt: bool) -> "list[bytes]":
        if encrypt and not self.session_key:
            raise RuntimeError("no session key yet")
        self.handle = (self.handle + 1) & 0xFF
        length = len(data)
        payload = data
        if encrypt:
            key = bytes(b ^ self.handle for b in self.session_key)
            body = data + struct.pack("<I", self.seq)
            body += struct.pack("<I", zlib.crc32(body) & 0xFFFFFFFF)
            self.seq = (self.seq + 1) & 0xFFFFFFFF
            body += b"\x00" * (-len(body) % 16)
            payload = _aes_ecb(key).encrypt(body)

        max_chunk = min(512, max(23, self.mtu) - 3)
        header = 11                      # 5 (ext. header) + 4 (len) + 2 (type)
        chunks, remaining, count = [], len(payload), 0
        while remaining > 0:
            room = max_chunk - header
            n = min(remaining, room)
            flags = FLAG_ENCRYPTED if encrypt else 0
            head = bytearray()
            if count == 0:
                flags |= FLAG_FIRST
            if remaining <= room:
                flags |= FLAG_LAST | FLAG_ACK
            head += bytes([0x03, flags, 0x00, self.handle, count])
            if count == 0:
                head += struct.pack("<IH", length, endpoint)
            off = len(payload) - remaining
            chunks.append(bytes(head) + payload[off:off + n])
            remaining -= n
            header = 5
            count += 1
        return chunks


class ChunkDecoder:
    def __init__(self, on_payload: Callable[[int, bytes], None]):
        self.on_payload = on_payload
        self.session_key: Optional[bytes] = None
        self._handle = None
        self._type = 0
        self._length = 0
        self._buf = bytearray()
        self.last_handle = 0
        self.last_count = 0

    def reset(self):
        self._handle = None

    def feed(self, data: bytes) -> bool:
        """Returns True if the peer wants an ACK for this chunk."""
        if data[0] != 0x03:
            return False
        flags = data[1]
        enc, first, last, ack = (bool(flags & f) for f in (FLAG_ENCRYPTED, FLAG_FIRST, FLAG_LAST, FLAG_ACK))
        handle, count = data[3], data[4]            # data[2] = extended header byte
        if self._handle is not None and self._handle != handle:
            return False
        self.last_handle, self.last_count = handle, count
        i = 5
        if first:
            self._length, self._type = struct.unpack_from("<IH", data, i)
            i += 6
            self._handle = handle
            self._buf = bytearray()
        self._buf += data[i:]
        if last:
            buf = bytes(self._buf)
            if enc:
                if not self.session_key:
                    self.reset()
                    return False
                key = bytes(b ^ handle for b in self.session_key)
                buf = _aes_ecb(key).decrypt(buf[: len(buf) - len(buf) % 16])[: self._length]
            self.on_payload(self._type, buf)
            self.reset()
        return ack

    def ack_packet(self) -> bytes:
        return bytes([0x04, 0x00, self.last_handle, 0x01, self.last_count])
