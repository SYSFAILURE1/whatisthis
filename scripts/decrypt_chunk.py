#!/usr/bin/env python3
from __future__ import annotations
import argparse, json, base64, requests
from lib.canonical import canonical_dumps
from lib.crypto_envelope import unb64, unwrap_dek, decrypt_chunk_object

def get(url: str, api_key: str, path: str):
    h = {}
    if api_key:
        h["X-API-KEY"] = api_key
    r = requests.get(url.rstrip("/") + path, headers=h)
    if r.status_code >= 300:
        raise SystemExit(r.text)
    return r.json()

def post(url: str, api_key: str, path: str, body):
    h = {"Content-Type":"application/json"}
    if api_key:
        h["X-API-KEY"] = api_key
    r = requests.post(url.rstrip("/") + path, headers=h, data=canonical_dumps(body).encode("utf-8"))
    if r.status_code >= 300:
        raise SystemExit(r.text)
    return r.json()

def read_b64(p: str) -> bytes:
    return base64.b64decode(open(p,"r",encoding="utf-8").read().strip().encode("ascii"))

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--object-store", required=True)
    ap.add_argument("--api-key", default="")
    ap.add_argument("--manifest-cid", required=True)
    ap.add_argument("--chunk-cid", required=True)
    ap.add_argument("--recipient-x25519-sk-b64", required=True)
    ap.add_argument("--kid", default="", help="optional: select envelope by kid (basename)")
    args = ap.parse_args()

    env = get(args.object_store, args.api_key, f"/v2/objects/{args.manifest_cid}")
    manifest = env["manifest"]
    enc = manifest.get("encryption",{})
    if not enc.get("enabled"):
        raise SystemExit("manifest indicates encryption disabled")

    envelopes = enc.get("dek_envelopes", [])
    if not envelopes:
        raise SystemExit("no dek_envelopes present; provide --dek-out-b64 at ingest or add recipients")
    if args.kid:
        envelopes = [e for e in envelopes if e.get("kid")==args.kid]
        if not envelopes:
            raise SystemExit("no envelope matches kid")
    envelope = envelopes[0]

    rsk = read_b64(args.recipient_x25519_sk_b64)
    context = canonical_dumps({"thread_id": manifest["thread_id"], "bundle_id": manifest["bundle_id"]}).encode("utf-8")
    dek = unwrap_dek(rsk, envelope, context=context)

    enc_chunk = get(args.object_store, args.api_key, f"/v2/objects/{args.chunk_cid}")
    chunk = decrypt_chunk_object(enc_chunk, dek=dek)
    print(json.dumps(chunk, indent=2, ensure_ascii=False))

if __name__ == "__main__":
    main()
