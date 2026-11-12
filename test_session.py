"""Loopback test: a fake 'watch' implemented with the same crypto, to validate framing + handshake."""
import os, struct
from Crypto.Cipher import AES
from zepp import ecdh_b163 as ec
from zepp.chunked import ChunkEncoder, ChunkDecoder
from zepp.session import ZeppSession

key = os.urandom(16)
to_watch, to_phone = [], []

# fake watch
w_priv = ec.generate_private(); w_pub = ec.generate_public(w_priv); w_rand = os.urandom(16)
w_enc = ChunkEncoder(23); state = {}
def watch_payload(ep, p):
    if ep == 0x82 and p[0] == 4:
        shared = ec.generate_shared(w_priv, p[4:52])
        sess = bytes(shared[i+8] ^ key[i] for i in range(16))
        state["sess"] = sess
        w_enc.set_encryption(struct.unpack_from("<I", shared)[0], sess); w_dec.session_key = sess
        to_phone.extend(w_enc.encode(0x82, bytes([0x10,4,1]) + w_rand + w_pub, False))
    elif ep == 0x82 and p[0] == 5:
        ok = p[1:17] == AES.new(key, AES.MODE_ECB).encrypt(w_rand) and p[17:33] == AES.new(state["sess"], AES.MODE_ECB).encrypt(w_rand)
        to_phone.extend(w_enc.encode(0x82, bytes([0x10,5,1 if ok else 0x25]), False))
    elif ep == 0x29:      # encrypted battery request -> encrypted reply
        to_phone.extend(w_enc.encode(0x29, bytes([4,0,87,0]) + bytes(17), True))
w_dec = ChunkDecoder(watch_payload)

result = {}
s = ZeppSession(key, to_watch.append, lambda a: None, mtu=23)
s.on_auth_done = lambda e: result.setdefault("auth", e)
s.handlers[0x29] = lambda p: result.setdefault("bat", s.parse_battery(p))

def pump():
    while to_watch or to_phone:
        while to_watch: w_dec.feed(to_watch.pop(0))
        while to_phone: s.on_notify(to_phone.pop(0))

s.start_auth(); pump()
assert s.authenticated and result["auth"] is None, result
s.request_battery(); pump()
print("auth OK, encrypted round-trip OK:", result["bat"])
# wrong key must fail
key = os.urandom(16); result.clear()
s2 = ZeppSession(os.urandom(16), to_watch.append, lambda a: None); s2.on_auth_done = lambda e: result.setdefault("auth", e)
s = s2; s2.start_auth(); pump()
print("wrong key ->", result["auth"])
