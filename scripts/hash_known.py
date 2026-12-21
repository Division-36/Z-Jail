#!/usr/bin/env python3
import hashlib
e=hashlib.blake2b(b'',digest_size=32).hexdigest()
a=hashlib.blake2b(b'abc',digest_size=32).hexdigest()
print(f"empty: {e}\nabc:   {a}")
assert e=="0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8"
assert a=="bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319"
print("OK")
