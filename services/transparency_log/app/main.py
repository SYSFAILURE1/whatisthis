from __future__ import annotations
import os, json, time
from pathlib import Path
from typing import Any, Dict, List, Optional
from fastapi import FastAPI, HTTPException, Header, Depends
from pydantic import BaseModel

from lib.canonical import canonical_dumps, sha256_hex
from lib.ctlog import mth_hex, consistency_proof
from lib.signing import gen_keypair, sign, b64, unb64

DATA_DIR = Path(os.environ.get("LOG_DATA_DIR", "./data")).resolve()
API_KEY = os.environ.get("LOG_API_KEY", "")
REQUIRE_API_KEY = os.environ.get("LOG_REQUIRE_API_KEY", "0") == "1"

# Log signing key (Ed25519). If not provided, one is generated and stored under DATA_DIR/keys.
LOG_SK_B64 = os.environ.get("LOG_SK_B64", "")
LOG_PK_B64 = os.environ.get("LOG_PK_B64", "")

def require_api_key(x_api_key: Optional[str] = Header(default=None, alias="X-API-KEY")) -> None:
    if not REQUIRE_API_KEY:
        return
    if not API_KEY:
        raise HTTPException(status_code=500, detail="REQUIRE_API_KEY=1 but LOG_API_KEY empty")
    if x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail="Invalid API key")

def _entries_path() -> Path:
    return DATA_DIR/"log"/"entries.jsonl"

def _keys_dir() -> Path:
    return DATA_DIR/"keys"

def _ensure_log_keys() -> tuple[bytes, bytes]:
    global LOG_SK_B64, LOG_PK_B64
    if LOG_SK_B64 and LOG_PK_B64:
        return unb64(LOG_SK_B64), unb64(LOG_PK_B64)

    kd = _keys_dir()
    kd.mkdir(parents=True, exist_ok=True)
    skp = kd/"log_ed25519_sk.b64"
    pkp = kd/"log_ed25519_pk.b64"
    if skp.exists() and pkp.exists():
        sk = unb64(skp.read_text(encoding="utf-8").strip())
        pk = unb64(pkp.read_text(encoding="utf-8").strip())
        return sk, pk

    sk, pk = gen_keypair()
    skp.write_text(b64(sk), encoding="utf-8")
    pkp.write_text(b64(pk), encoding="utf-8")
    return sk, pk

def _load_entry_hashes() -> List[bytes]:
    p = _entries_path()
    if not p.exists():
        return []
    out: List[bytes] = []
    for ln in p.read_text(encoding="utf-8").splitlines():
        if not ln.strip():
            continue
        o = json.loads(ln)
        out.append(bytes.fromhex(o["entry_hash"]))
    return out

def _append_entry(entry: Dict[str, Any]) -> str:
    payload = canonical_dumps(entry).encode("utf-8")
    entry_hash = sha256_hex(payload)
    p = _entries_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8") as f:
        f.write(json.dumps({"entry_hash": entry_hash, "entry": entry}, ensure_ascii=False) + "\n")
    return entry_hash

def _sth(entry_hashes: List[bytes]) -> Dict[str, Any]:
    # STH = Signed Tree Head (RFC6962-like): tree_size, root, timestamp, signature
    sk, pk = _ensure_log_keys()
    tree_size = len(entry_hashes)
    root = mth_hex([h for h in entry_hashes])  # leaves are entry_hash bytes
    ts = int(time.time() * 1000)
    sth_obj = {"tree_size": tree_size, "root": root, "timestamp_ms": ts, "log_id": "main"}
    sig = sign(sk, canonical_dumps(sth_obj).encode("utf-8"))
    return {**sth_obj, "signature_b64": b64(sig), "public_key_b64": b64(pk), "alg": "ed25519"}

class LogAppendRequest(BaseModel):
    thread_id: str
    bundle_id: str
    merkle_root: str
    signer: str
    timestamp: str

class InclusionRequest(BaseModel):
    entry_hash: str
    tree_size: Optional[int] = None  # optional snapshot size

class ConsistencyRequest(BaseModel):
    from_size: int
    to_size: int

app = FastAPI(title="Transparency Log", version="3.0.0")

@app.get("/health")
def health():
    return {"ok": True}

@app.post("/v3/log:append", dependencies=[Depends(require_api_key)])
def append(req: LogAppendRequest):
    entry_hash = _append_entry(req.model_dump())
    hs = _load_entry_hashes()
    sth = _sth(hs)
    return {"entry_hash": entry_hash, "sth": sth}

@app.get("/v3/log:sth", dependencies=[Depends(require_api_key)])
def sth():
    hs = _load_entry_hashes()
    return _sth(hs)

@app.post("/v3/log:prove_inclusion", dependencies=[Depends(require_api_key)])
def prove_inclusion(req: InclusionRequest):
    hs = _load_entry_hashes()
    if not hs:
        raise HTTPException(status_code=404, detail="empty log")
    # snapshot size
    size = int(req.tree_size) if req.tree_size is not None else len(hs)
    if size < 1 or size > len(hs):
        raise HTTPException(status_code=400, detail="invalid tree_size")
    hs_snap = hs[:size]

    target = bytes.fromhex(req.entry_hash)
    try:
        index = hs_snap.index(target)
    except ValueError:
        raise HTTPException(status_code=404, detail="entry not found in snapshot")
    # Use ctlog.inclusion_proof which expects raw leaves; our leaves are entry_hash bytes.
    from lib.ctlog import inclusion_proof
    proof = [p.hex() for p in inclusion_proof(hs_snap, index)]
    sth_obj = _sth(hs_snap)
    return {"sth": sth_obj, "index": index, "proof": proof, "entry_hash": req.entry_hash}

@app.post("/v3/log:prove_consistency", dependencies=[Depends(require_api_key)])
def prove_consistency(req: ConsistencyRequest):
    hs = _load_entry_hashes()
    n = len(hs)
    m = int(req.from_size)
    t = int(req.to_size)
    if m < 0 or t < 0 or m > t or t > n:
        raise HTTPException(status_code=400, detail="invalid sizes")
    proof = [p.hex() for p in consistency_proof(hs, m, t)]
    # Provide STHs for both sizes so clients can pin/compare roots
    sth_m = _sth(hs[:m])
    sth_t = _sth(hs[:t])
    return {"from_size": m, "to_size": t, "proof": proof, "sth_from": sth_m, "sth_to": sth_t}
