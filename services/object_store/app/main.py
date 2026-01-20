from __future__ import annotations
import os, json
from pathlib import Path
from typing import Any, Dict, List, Optional
from fastapi import FastAPI, HTTPException, Header, Depends
from pydantic import BaseModel, Field

from lib.canonical import canonical_dumps
from lib.cid import cid_for_json
from lib.merkle import merkle_root, range_proof_minimal
from lib.signing import verify as sig_verify, unb64

MODE = os.environ.get("STORE_MODE", "fs")  # fs | s3
DATA_DIR = Path(os.environ.get("STORE_DATA_DIR", "./data")).resolve()
API_KEY = os.environ.get("STORE_API_KEY", "")
REQUIRE_API_KEY = os.environ.get("STORE_REQUIRE_API_KEY", "0") == "1"

S3_ENDPOINT = os.environ.get("STORE_S3_ENDPOINT", "")
S3_BUCKET = os.environ.get("STORE_S3_BUCKET", "continuity")
S3_ACCESS_KEY = os.environ.get("STORE_S3_ACCESS_KEY", "")
S3_SECRET_KEY = os.environ.get("STORE_S3_SECRET_KEY", "")
S3_REGION = os.environ.get("STORE_S3_REGION", "us-east-1")

def require_api_key(x_api_key: Optional[str] = Header(default=None, alias="X-API-KEY")) -> None:
    if not REQUIRE_API_KEY:
        return
    if not API_KEY:
        raise HTTPException(status_code=500, detail="REQUIRE_API_KEY=1 but STORE_API_KEY empty")
    if x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail="Invalid API key")

def _s3():
    import boto3
    from botocore.config import Config
    session = boto3.session.Session()
    return session.client(
        "s3",
        endpoint_url=S3_ENDPOINT or None,
        aws_access_key_id=S3_ACCESS_KEY or None,
        aws_secret_access_key=S3_SECRET_KEY or None,
        region_name=S3_REGION,
        config=Config(signature_version="s3v4"),
    )

def _fs_path_for_cid(cid: str) -> Path:
    shard = cid[-4:]
    return DATA_DIR/"objects"/shard/f"{cid}.json"

def put_object(cid: str, payload_bytes: bytes) -> None:
    if MODE == "s3":
        s3 = _s3()
        s3.put_object(Bucket=S3_BUCKET, Key=f"objects/{cid}.json", Body=payload_bytes, ContentType="application/json")
        return
    p = _fs_path_for_cid(cid)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(payload_bytes)

def get_object(cid: str) -> bytes:
    if MODE == "s3":
        s3 = _s3()
        try:
            obj = s3.get_object(Bucket=S3_BUCKET, Key=f"objects/{cid}.json")
        except Exception:
            raise HTTPException(status_code=404, detail="Object not found")
        return obj["Body"].read()
    p = _fs_path_for_cid(cid)
    if not p.exists():
        raise HTTPException(status_code=404, detail="Object not found")
    return p.read_bytes()

class PutObjectRequest(BaseModel):
    obj: Dict[str, Any]

class BatchGetRequest(BaseModel):
    cids: List[str] = Field(min_length=1, max_length=512)

class RangeMultiProofRequest(BaseModel):
    leaves: List[str] = Field(min_length=1)
    start: int
    end: int

class VerifyManifestRequest(BaseModel):
    manifest: Dict[str, Any]
    public_key_b64: str
    signature_b64: str

app = FastAPI(title="Merkle Object Store", version="4.0.0")

@app.get("/health")
def health():
    return {"ok": True, "mode": MODE}

@app.post("/v2/objects:put", dependencies=[Depends(require_api_key)])
def put(req: PutObjectRequest):
    cid = cid_for_json(req.obj)
    payload = canonical_dumps(req.obj).encode("utf-8")
    put_object(cid, payload)
    return {"cid": cid}

@app.get("/v2/objects/{cid}", dependencies=[Depends(require_api_key)])
def get(cid: str):
    raw = get_object(cid)
    return json.loads(raw.decode("utf-8"))

@app.post("/v2/objects:batch_get", dependencies=[Depends(require_api_key)])
def batch_get(req: BatchGetRequest):
    out = {}
    for cid in req.cids:
        raw = get_object(cid)
        out[cid] = json.loads(raw.decode("utf-8"))
    return out

@app.post("/v2/merkle:root", dependencies=[Depends(require_api_key)])
def merkle_root_endpoint(leaves: List[str]):
    b = [bytes.fromhex(x) for x in leaves]
    return {"root": merkle_root(b).hex()}

@app.post("/v4/merkle:prove_range_minimal", dependencies=[Depends(require_api_key)])
def prove_range_compact(req: RangeMultiProofRequest):
    leaves_bytes = [bytes.fromhex(x) for x in req.leaves]
    mp = range_proof_minimal(leaves_bytes, req.start, req.end)
    root = merkle_root(leaves_bytes).hex()
    return {"root": root, "range_proof": mp}

@app.post("/v2/manifest:verify_signature", dependencies=[Depends(require_api_key)])
def verify_signature(req: VerifyManifestRequest):
    msg = canonical_dumps(req.manifest).encode("utf-8")
    ok = sig_verify(unb64(req.public_key_b64), msg, unb64(req.signature_b64))
    return {"ok": bool(ok)}
