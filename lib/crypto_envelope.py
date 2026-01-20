from __future__ import annotations
import os, base64, json
from dataclasses import dataclass
from typing import Dict, Any, List, Tuple, Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

from .canonical import canonical_dumps, sha256, sha256_hex

def b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")

def unb64(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))

def gen_dek() -> bytes:
    # 256-bit DEK
    return os.urandom(32)

def encrypt_aesgcm(key: bytes, plaintext: bytes, aad: bytes) -> Tuple[bytes, bytes]:
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, plaintext, aad)
    return nonce, ct

def decrypt_aesgcm(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    return AESGCM(key).decrypt(nonce, ciphertext, aad)

def _kdf(shared: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(shared)

def wrap_dek_for_recipient(recipient_pk_raw: bytes, dek: bytes, context: bytes) -> Dict[str, Any]:
    """
    X25519 ECDH -> HKDF -> AESGCM wraps DEK.
    Output contains ephemeral public key and wrapped key.
    """
    rpk = X25519PublicKey.from_public_bytes(recipient_pk_raw)
    esk = X25519PrivateKey.generate()
    epk = esk.public_key().public_bytes_raw()
    shared = esk.exchange(rpk)
    salt = sha256(context)[:16]
    kek = _kdf(shared, salt=salt, info=b"mirrorarchitect/dek-wrap/v1"+context, length=32)
    nonce, ct = encrypt_aesgcm(kek, dek, aad=context)
    return {
        "alg": "x25519-hkdf-sha256-aes256gcm",
        "epk_b64": b64(epk),
        "nonce_b64": b64(nonce),
        "wrapped_dek_b64": b64(ct),
        "kek_salt_hex": salt.hex(),
    }

def unwrap_dek(recipient_sk_raw: bytes, envelope: Dict[str, Any], context: bytes) -> bytes:
    rsk = X25519PrivateKey.from_private_bytes(recipient_sk_raw)
    epk = X25519PublicKey.from_public_bytes(unb64(envelope["epk_b64"]))
    shared = rsk.exchange(epk)
    salt = bytes.fromhex(envelope["kek_salt_hex"])
    kek = _kdf(shared, salt=salt, info=b"mirrorarchitect/dek-wrap/v1"+context, length=32)
    dek = decrypt_aesgcm(kek, unb64(envelope["nonce_b64"]), unb64(envelope["wrapped_dek_b64"]), aad=context)
    if len(dek) != 32:
        raise ValueError("invalid dek length")
    return dek

def encrypt_chunk_object(chunk_obj: Dict[str, Any], dek: bytes, aad_obj: Dict[str, Any]) -> Dict[str, Any]:
    plaintext = canonical_dumps(chunk_obj).encode("utf-8")
    commitment = sha256_hex(plaintext)  # plaintext commitment (auditable after decrypt)
    aad = canonical_dumps(aad_obj).encode("utf-8")
    nonce, ct = encrypt_aesgcm(dek, plaintext, aad=aad)
    return {
        "v": 1,
        "enc": "AES-256-GCM",
        "nonce_b64": b64(nonce),
        "ciphertext_b64": b64(ct),
        "aad": aad_obj,
        "plaintext_commitment_sha256": commitment,
    }

def decrypt_chunk_object(enc_obj: Dict[str, Any], dek: bytes) -> Dict[str, Any]:
    aad = canonical_dumps(enc_obj["aad"]).encode("utf-8")
    pt = decrypt_aesgcm(dek, unb64(enc_obj["nonce_b64"]), unb64(enc_obj["ciphertext_b64"]), aad=aad)
    # Verify commitment
    commit = enc_obj.get("plaintext_commitment_sha256","")
    if commit and sha256_hex(pt) != commit:
        raise ValueError("plaintext commitment mismatch")
    return json.loads(pt.decode("utf-8"))
