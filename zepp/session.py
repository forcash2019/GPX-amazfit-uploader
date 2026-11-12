"""Transport-agnostic Zepp OS session: ECDH handshake + encrypted endpoint calls."""
import struct
from Crypto.Cipher import AES
from . import ecdh_b163
from .chunked import ChunkEncoder, ChunkDecoder

EP_SERVICES, EP_AUTH, EP_BATTERY, EP_STEPS, EP_HEART_RATE = 0x0000, 0x0082, 0x0029, 0x0016, 0x001D


def parse_auth_key(text: str) -> bytes:
    """Accepts '0x…' or bare 32 hex chars."""
    t = text.strip()
    if t.lower().startswith("0x"):
        t = t[2:]
    key = bytes.fromhex(t)
    if len(key) != 16:
        raise ValueError("auth key must be 16 bytes (32 hex chars)")
    return key


class AuthError(Exception):
    pass


class ZeppSession:
    """
    send_chunk(chunk: bytes)  -> writes to characteristic 00000016-0000-3512-2118-0009af100700
    send_ack(pkt: bytes)      -> writes to characteristic 00000017-0000-3512-2118-0009af100700
    Feed notifications from 0x…17 into on_notify().
    """

    def __init__(self, auth_key: bytes, send_chunk, send_ack, mtu: int = 23):
        self.auth_key = auth_key
        self._send_chunk, self._send_ack = send_chunk, send_ack
        self.enc = ChunkEncoder(mtu)
        self.dec = ChunkDecoder(self._on_payload)
        self.priv = b""
        self.authenticated = False
        self.services = {}            # endpoint -> encrypted?
        self.handlers = {}            # endpoint -> callable(payload)
        self.auth_future = None       # set by transport (asyncio.Future) – optional
        self.on_auth_done = None

    # ---- low level -------------------------------------------------------
    def set_mtu(self, mtu: int):
        self.enc.mtu = mtu

    def on_notify(self, data: bytes):
        if self.dec.feed(bytes(data)):
            self._send_ack(self.dec.ack_packet())

    def call(self, endpoint: int, payload: bytes, encrypt: "bool | None" = None):
        if encrypt is None:
            encrypt = self.services.get(endpoint, endpoint != EP_AUTH and endpoint != EP_SERVICES)
        for chunk in self.enc.encode(endpoint, payload, encrypt):
            self._send_chunk(chunk)

    # ---- handshake -------------------------------------------------------
    def start_auth(self):
        self.enc.reset(); self.dec.reset()
        self.priv = ecdh_b163.generate_private()
        pub = ecdh_b163.generate_public(self.priv)
        self.call(EP_AUTH, bytes([0x04, 0x02, 0x00, 0x02]) + pub, encrypt=False)

    def _on_auth(self, p: bytes):
        if p[0] != 0x10:
            return
        if p[1] == 0x04:                                   # watch random + watch public key
            if p[2] != 0x01:
                raise AuthError(f"pub-key command failed: 0x{p[2]:02x}")
            remote_random, remote_pub = p[3:19], p[19:67]
            shared = ecdh_b163.generate_shared(self.priv, remote_pub)
            seq = struct.unpack_from("<I", shared, 0)[0]
            session = bytes(shared[i + 8] ^ self.auth_key[i] for i in range(16))
            self.enc.set_encryption(seq, session)
            self.dec.session_key = session
            r1 = AES.new(self.auth_key, AES.MODE_ECB).encrypt(remote_random)
            r2 = AES.new(session, AES.MODE_ECB).encrypt(remote_random)
            self.call(EP_AUTH, b"\x05" + r1 + r2, encrypt=False)
        elif p[1] == 0x05:                                 # result
            if p[2] == 0x25:
                self._finish(AuthError("wrong auth key"))
            elif p[2] != 0x01:
                self._finish(AuthError(f"session-key failure: 0x{p[2]:02x}"))
            else:
                self.authenticated = True
                self._finish(None)

    def _finish(self, err):
        if self.on_auth_done:
            self.on_auth_done(err)

    # ---- dispatch --------------------------------------------------------
    def _on_payload(self, endpoint: int, payload: bytes):
        if endpoint == EP_AUTH:
            self._on_auth(payload)
        elif endpoint == EP_SERVICES and payload[0] == 0x04:
            n = struct.unpack_from("<H", payload, 1)[0]
            self.services = {}
            for i in range(n):
                ep, enc = struct.unpack_from("<HB", payload, 3 + 3 * i)
                self.services[ep] = bool(enc)
        h = self.handlers.get(endpoint)
        if h:
            h(payload)

    def request_services(self):
        self.call(EP_SERVICES, b"\x03", encrypt=False)

    def request_battery(self):
        self.call(EP_BATTERY, b"\x03")

    @staticmethod
    def parse_battery(payload: bytes):
        # payload = 04 <?> <level%> <state> …  (Gadgetbridge HuamiBatteryInfo: data = payload[1:])
        return {"level": payload[2], "charging": payload[3] == 1}
