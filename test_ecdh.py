import os, time
from zepp import ecdh_b163 as e
assert e.on_curve((e.GX, e.GY)), "G not on curve"
assert e._scalar_mul(e.ORDER, (e.GX, e.GY)) is None, "n*G != O"
t=time.time()
a, b = e.generate_private(), e.generate_private()
A, B = e.generate_public(a), e.generate_public(b)
assert e.generate_shared(a, B) == e.generate_shared(b, A)
print("ECDH OK, %.2fs" % (time.time()-t))
