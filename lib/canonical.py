from __future__ import annotations
import json
from typing import Any

# Canonical JSON (JCS-like)
# - sort keys
# - UTF-8 output (Python str returned; encode('utf-8') for bytes)
# - no whitespace
# - disallow NaN/Infinity (JCS forbids non-finite numbers)
#
# NOTE: Full RFC8785 compliance for number formatting requires strict control over floats.
# This implementation is maximally stable for typical JSON produced by your pipeline (ints/strings/bools/null).
# If you store floats, prefer encoding them as strings or Decimals upstream.
def canonical_dumps(obj: Any) -> str:
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )

def sha256(data: bytes) -> bytes:
    import hashlib
    return hashlib.sha256(data).digest()

def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    import hashlib
    return hashlib.sha256(data).hexdigest()
