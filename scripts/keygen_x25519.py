#!/usr/bin/env python3
from __future__ import annotations
import os
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
import base64

def b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")

def main():
    sk = X25519PrivateKey.generate()
    pk = sk.public_key()
    sk_raw = sk.private_bytes_raw()
    pk_raw = pk.public_bytes_raw()
    os.makedirs("keys", exist_ok=True)
    open("keys/x25519_sk.b64","w",encoding="utf-8").write(b64(sk_raw))
    open("keys/x25519_pk.b64","w",encoding="utf-8").write(b64(pk_raw))
    print("wrote keys/x25519_sk.b64 and keys/x25519_pk.b64")

if __name__ == "__main__":
    main()
