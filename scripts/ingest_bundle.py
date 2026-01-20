#!/usr/bin/env python3
from __future__ import annotations
import argparse, json, os, datetime, requests
from typing import Any, Dict, List

from lib.canonical import canonical_dumps
from lib.merkle import merkle_root
from lib.signing import gen_keypair, sign, b64
from lib.crypto_envelope import gen_dek, wrap_dek_for_recipient, encrypt_chunk_object

def post(url: str, api_key: str, path: str, body: Any) -> Any:
    h = {"Content-Type":"application/json"}
    if api_key:
        h["X-API-KEY"] = api_key
    r = requests.post(url.rstrip("/") + path, headers=h, data=canonical_dumps(body).encode("utf-8"))
    if r.status_code >= 300:
        raise SystemExit(f"HTTP {r.status_code}: {r.text}")
    return r.json()

def get(url: str, api_key: str, path: str) -> Any:
    h = {}
    if api_key:
        h["X-API-KEY"] = api_key
    r = requests.get(url.rstrip("/") + path, headers=h)
    if r.status_code >= 300:
        raise SystemExit(f"HTTP {r.status_code}: {r.text}")
    return r.json()

def read_b64_file(p: str) -> bytes:
    import base64
    s = open(p, "r", encoding="utf-8").read().strip()
    return base64.b64decode(s.encode("ascii"))

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bundle", required=True)
    ap.add_argument("--object-store", required=True)
    ap.add_argument("--log", required=True)
    ap.add_argument("--api-key", default="")
    ap.add_argument("--chunk-size", type=int, default=128)
    ap.add_argument("--keypair-out", default="./keys", help="writes manifest signing keypair (ed25519 raw b64)")
    ap.add_argument("--encrypt", action="store_true", help="encrypt chunk payloads (AES-256-GCM)")
    ap.add_argument("--recipient-x25519-pk-b64", action="append", default=[], help="path(s) to recipient X25519 public key b64")
    ap.add_argument("--dek-out-b64", default="", help="(dev) write raw DEK b64 here; keep secret")
    args = ap.parse_args()

    bundle = json.loads(open(args.bundle, "r", encoding="utf-8").read())
    events = bundle.get("events") or []
    meta = bundle.get("meta") or {}
    if not events:
        raise SystemExit("bundle.events empty")

    thread_id = meta.get("thread_id") or "unknown"
    bundle_id = meta.get("bundle_id") or "unknown"
    created_at = datetime.datetime.now(datetime.timezone.utc).isoformat()

    # Previous STH to support consistency checks
    prev_sth = get(args.log, args.api_key, "/v3/log:sth")
    prev_size = int(prev_sth.get("tree_size", 0))

    dek = None
    dek_envelopes: List[Dict[str, Any]] = []
    if args.encrypt:
        dek = gen_dek()
        if args.dek_out_b64:
            open(args.dek_out_b64, "w", encoding="utf-8").write(b64(dek))
        # Wrap DEK for each recipient (X25519)
        context = canonical_dumps({"thread_id": thread_id, "bundle_id": bundle_id}).encode("utf-8")
        for pk_path in args.recipient_x25519_pk_b64:
            pk_raw = read_b64_file(pk_path)
            env = wrap_dek_for_recipient(pk_raw, dek, context=context)
            env["kid"] = os.path.basename(pk_path)
            dek_envelopes.append(env)

    chunks = []
    leaf_bytes: List[bytes] = []
    for i in range(0, len(events), args.chunk_size):
        sub = events[i:i+args.chunk_size]
        seq_start = sub[0]["seq"]
        seq_end = sub[-1]["seq"]
        chunk_obj = {"v":1,"chunk_index":len(chunks),"seq_start":seq_start,"seq_end":seq_end,"events":sub}

        if args.encrypt:
            assert dek is not None
            aad_obj = {"thread_id": thread_id, "bundle_id": bundle_id, "chunk_index": len(chunks)}
            store_obj = encrypt_chunk_object(chunk_obj, dek=dek, aad_obj=aad_obj)
            put_resp = post(args.object_store, args.api_key, "/v2/objects:put", {"obj": store_obj})
            chunk_cid = put_resp["cid"]
            chunks.append({
                "chunk_index": len(chunks),
                "seq_start": seq_start,
                "seq_end": seq_end,
                "chunk_cid": chunk_cid,
                "encrypted": True,
                "plaintext_commitment_sha256": store_obj["plaintext_commitment_sha256"]
            })
        else:
            put_resp = post(args.object_store, args.api_key, "/v2/objects:put", {"obj": chunk_obj})
            chunk_cid = put_resp["cid"]
            chunks.append({"chunk_index": len(chunks), "seq_start": seq_start, "seq_end": seq_end, "chunk_cid": chunk_cid, "encrypted": False})

        leaf_hex = chunk_cid.split("cidv1-sha256-")[-1]
        leaf_bytes.append(bytes.fromhex(leaf_hex))

    root = merkle_root(leaf_bytes).hex()

    manifest = {
        "v": 2,
        "thread_id": thread_id,
        "bundle_id": bundle_id,
        "merkle_root": root,
        "event_count": len(events),
        "seq_min": events[0]["seq"],
        "seq_max": events[-1]["seq"],
        "created_at": created_at,
        "encryption": {
            "enabled": bool(args.encrypt),
            "chunk_payload": "AES-256-GCM" if args.encrypt else "none",
            "dek_wrapped_for": len(dek_envelopes),
            "dek_envelopes": dek_envelopes,
        },
        "capture_provenance": {"source":"LLMThreadBundle.v1","ingester":"ingest_bundle.py","chunk_size":args.chunk_size},
        "chunks": chunks
    }

    # Sign manifest
    key_dir = os.path.abspath(args.keypair_out)
    os.makedirs(key_dir, exist_ok=True)
    sk, pk = gen_keypair()
    open(os.path.join(key_dir, "ed25519_sk.b64"), "w").write(b64(sk))
    open(os.path.join(key_dir, "ed25519_pk.b64"), "w").write(b64(pk))

    sig = sign(sk, canonical_dumps(manifest).encode("utf-8"))
    manifest_envelope = {"manifest": manifest, "signature": b64(sig), "public_key": b64(pk), "alg":"ed25519"}
    put_manifest = post(args.object_store, args.api_key, "/v2/objects:put", {"obj": manifest_envelope})
    manifest_cid = put_manifest["cid"]

    # Log append (v3)
    log_entry = {"thread_id": thread_id, "bundle_id": bundle_id, "merkle_root": root, "signer":"ed25519:"+b64(pk)[:16], "timestamp": created_at}
    append_resp = post(args.log, args.api_key, "/v3/log:append", log_entry)
    entry_hash = append_resp["entry_hash"]
    sth = append_resp["sth"]

    pointer = {
        "schema":"PointerCapsule.v2",
        "lookup":{"manifest_cid": manifest_cid},
        "expected":{
            "merkle_root": root,
            "event_count": len(events),
            "transparency":{
                "log_id":"main",
                "tree_size": sth["tree_size"],
                "checkpoint_root": sth["root"],
                "entry_hash": entry_hash,
                "previous_tree_size": prev_size
            }
        },
        "rules":[
            "Fetch manifest envelope by manifest_cid.",
            "Verify ed25519 signature over manifest.",
            "Verify log inclusion proof for entry_hash at tree_size (STH-signed).",
            "Verify log consistency proof from previous_tree_size to tree_size.",
            "Fetch needed chunks by manifest.chunks[].chunk_cid.",
            "Verify Merkle range proofs against manifest.merkle_root before using.",
            "If chunks are encrypted: unwrap DEK locally and decrypt; verify plaintext commitments."
        ]
    }

    out_pointer = os.path.join(os.path.dirname(args.bundle), "pointer_capsule.v2.json")
    open(out_pointer, "w", encoding="utf-8").write(json.dumps(pointer, indent=2, ensure_ascii=False))
    print("manifest_cid:", manifest_cid)
    print("pointer_capsule:", out_pointer)
    print("log_sth:", sth)

if __name__ == "__main__":
    main()
