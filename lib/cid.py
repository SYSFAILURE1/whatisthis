from __future__ import annotations
from typing import Any
from .canonical import canonical_dumps, sha256_hex

CID_PREFIX = "cidv1-sha256-"

def cid_for_json(obj: Any) -> str:
    return CID_PREFIX + sha256_hex(canonical_dumps(obj))

def cid_for_bytes(b: bytes) -> str:
    return CID_PREFIX + sha256_hex(b)
