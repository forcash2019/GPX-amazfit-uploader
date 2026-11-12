"""
Сквозная проверка zepp/ble.py без часов: вместо bleak подставлен эмулятор часов, который
отвечает на настоящее рукопожатие/шифрование/фрейминг из пакета zepp.
Если pycryptodome не установлен, AES подменяется заглушкой (только для этого теста).
"""
import asyncio, os, struct, sys, types

try:
    from Crypto.Cipher import AES  # noqa: F401
    AES_NOTE = "настоящий AES"
except ImportError:
    class _FakeECB:                                    # НЕ AES: симметричный XOR, нужен только для проверки "проводки"
        def __init__(self, key): self.k = key
        def encrypt(self, b): return bytes(x ^ self.k[i % 16] ^ 0xA5 for i, x in enumerate(b))
        decrypt = encrypt
    _aes = types.ModuleType("Crypto.Cipher.AES"); _aes.MODE_ECB = 1; _aes.new = lambda key, mode: _FakeECB(key)
    _cipher = types.ModuleType("Crypto.Cipher"); _cipher.AES = _aes
    _crypto = types.ModuleType("Crypto"); _crypto.Cipher = _cipher
    sys.modules.update({"Crypto": _crypto, "Crypto.Cipher": _cipher, "Crypto.Cipher.AES": _aes})
    AES_NOTE = "заглушка вместо AES"

from Crypto.Cipher import AES
from zepp import ecdh_b163 as ec
from zepp.chunked import ChunkEncoder, ChunkDecoder
from test_filetransfer import FakeFtWatch

CHAR_WRITE = "00000016-0000-3512-2118-0009af100700"
CHAR_READ = "00000017-0000-3512-2118-0009af100700"
V3S, V3R = "fake-ft-v3-send", "fake-ft-v3-recv"
WATCH = None


class _Char:
    properties = ["write-without-response", "notify"]


class _Services:
    def get_characteristic(self, uuid): return _Char()


class FakeClient:                                       # вместо bleak.BleakClient
    def __init__(self, address):
        self.mtu_size, self.services, self.cbs = 247, _Services(), {}
    async def connect(self): WATCH.client = self
    async def start_notify(self, uuid, cb): self.cbs[uuid] = cb
    async def write_gatt_char(self, uuid, data, response=False): WATCH.on_write(uuid, bytes(data))
    async def disconnect(self): pass


bleak = types.ModuleType("bleak"); bleak.BleakClient = FakeClient; bleak.BleakScanner = object
sys.modules["bleak"] = bleak
import zepp.ble as ble                                   # noqa: E402
from zepp.gpxroute import ROUTE_URL                      # noqa: E402


class Watch:
    def __init__(self, ftw, ft_encrypted, list_ft=True):
        self.key = os.urandom(16)
        self.ftw, self.ft_encrypted, self.list_ft = ftw, ft_encrypted, list_ft
        self.priv = ec.generate_private(); self.pub = ec.generate_public(self.priv); self.rand = os.urandom(16)
        self.enc, self.dec, self.sess, self.client = ChunkEncoder(247), ChunkDecoder(self.on_payload), None, None

    def notify(self, uuid, data):
        cb = self.client.cbs[uuid]
        asyncio.get_running_loop().call_soon(cb, None, bytearray(data))

    def reply(self, ep, payload, encrypt):
        for c in self.enc.encode(ep, payload, encrypt):
            self.notify(CHAR_READ, c)

    def on_write(self, uuid, data):
        if uuid == CHAR_WRITE:
            self.dec.feed(data)
        elif uuid == V3S:
            for n in self.ftw.on_v3_write(data):
                self.notify(V3S, n)

    def on_payload(self, ep, p):
        if ep == 0x82 and p[0] == 4:
            shared = ec.generate_shared(self.priv, p[4:52])
            self.sess = bytes(shared[i + 8] ^ self.key[i] for i in range(16))
            self.enc.set_encryption(struct.unpack_from("<I", shared)[0], self.sess); self.dec.session_key = self.sess
            self.reply(0x82, bytes([0x10, 4, 1]) + self.rand + self.pub, False)
        elif ep == 0x82 and p[0] == 5:
            ok = (p[1:17] == AES.new(self.key, AES.MODE_ECB).encrypt(self.rand)
                  and p[17:33] == AES.new(self.sess, AES.MODE_ECB).encrypt(self.rand))
            self.reply(0x82, bytes([0x10, 5, 1 if ok else 0x25]), False)
        elif ep == 0x0000 and p[0] == 3:
            entries = [(0x0029, 1)] + ([(0x000D, int(self.ft_encrypted))] if self.list_ft else [])
            self.reply(0x0000, bytes([4]) + struct.pack("<H", len(entries))
                       + b"".join(struct.pack("<HB", e, f) for e, f in entries), False)
        elif ep == 0x000D:
            for r in self.ftw.on_endpoint(p):
                self.reply(0x000D, r, self.ft_encrypted)


async def scenario(version, ft_encrypted, chunk_size, data, mtu_note=""):
    global WATCH
    ftw = FakeFtWatch(version, chunk_size)
    WATCH = Watch(ftw, ft_encrypted)
    ble.CHAR_FT_V3_SEND, ble.CHAR_FT_V3_RECV = (V3S, V3R) if version >= 3 else (None, None)
    z = ble.ZeppBle("AA:BB:CC:DD:EE:FF", "0x" + WATCH.key.hex())
    await z.connect()
    info = await z.file_transfer_info()
    assert info["version"] == version and info["chunk_size"] == chunk_size, info
    progress = []
    await z.upload_file(ROUTE_URL, "track_42.dat", data, progress.append, timeout=20)
    await z.close()
    url, got = ftw.received["track_42.dat"]
    assert got == data and url == ROUTE_URL and progress[-1] == len(data)
    return info


async def failures():
    global WATCH
    data = b"x" * 100
    # часы не сообщили сервис 0x000D
    WATCH = Watch(FakeFtWatch(2, 100), False, list_ft=False)
    z = ble.ZeppBle("AA", "0x" + WATCH.key.hex()); await z.connect()
    try:
        await z.upload_file(ROUTE_URL, "t.dat", data); raise SystemExit("ожидалась ошибка")
    except RuntimeError as e:
        assert "0x000D" in str(e)
    await z.close()
    # v3, а UUID характеристик не заполнены
    WATCH = Watch(FakeFtWatch(3, 100), False)
    ble.CHAR_FT_V3_SEND = ble.CHAR_FT_V3_RECV = None
    z = ble.ZeppBle("AA", "0x" + WATCH.key.hex()); await z.connect()
    try:
        await z.upload_file(ROUTE_URL, "t.dat", data); raise SystemExit("ожидалась ошибка")
    except RuntimeError as e:
        assert "CHAR_FT_V3" in str(e)
    await z.close()
    # неверный ключ
    WATCH = Watch(FakeFtWatch(2, 100), False)
    z = ble.ZeppBle("AA", "0x" + os.urandom(16).hex())
    try:
        await z.connect(); raise SystemExit("ожидалась AuthError")
    except ble.AuthError:
        pass


async def main():
    data = bytes((i * 11 + 5) & 0xFF for i in range(3000))
    for version, enc, chunk in [(2, False, 200), (2, True, 200), (3, False, 128), (3, True, 64)]:
        info = await scenario(version, enc, chunk, data)
        print(f"  v{version}, endpoint {'шифрован' if enc else 'открыт'}, кусок {chunk}: OK")
    await failures()
    print("  ошибки (нет сервиса 0x000D / нет UUID v3 / неверный ключ): OK")


asyncio.run(main())
print(f"test_e2e_upload OK ({AES_NOTE})")
