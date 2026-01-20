#!/usr/bin/env python3
from __future__ import annotations
import argparse, json, os, requests
from lib.canonical import canonical_dumps
from lib.ctlog import verify_inclusion, verify_consistency
from lib.signing import verify as sig_verify, unb64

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

def verify_sth_signature(sth: dict) -> bool:
    # signature is over canonical JSON of STH fields excluding signature/public_key/alg
    msg = {
        "tree_size": sth["tree_size"],
        "root": sth["root"],
        "timestamp_ms": sth["timestamp_ms"],
        "log_id": sth.get("log_id","main"),
    }
    sig = unb64(sth["signature_b64"])
    pk = unb64(sth["public_key_b64"])
    return sig_verify(pk, canonical_dumps(msg).encode("utf-8"), sig)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--log", required=True)
    ap.add_argument("--api-key", default="")
    ap.add_argument("--state", default="./witness_state.json")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("pin-sth")

    inc = sub.add_parser("verify-inclusion")
    inc.add_argument("--entry-hash", required=True)
    inc.add_argument("--tree-size", type=int, default=None)

    cons = sub.add_parser("verify-consistency")
    cons.add_argument("--from-size", type=int, required=True)
    cons.add_argument("--to-size", type=int, required=True)

    args = ap.parse_args()

    state = {}
    if os.path.exists(args.state):
        state = json.loads(open(args.state,"r",encoding="utf-8").read())

    if args.cmd == "pin-sth":
        sth = get(args.log, args.api_key, "/v3/log:sth")
        ok = verify_sth_signature(sth)
        if not ok:
            raise SystemExit("STH signature invalid; refuse to pin")
        state["pinned_sth"] = sth
        open(args.state,"w",encoding="utf-8").write(json.dumps(state, indent=2))
        print(json.dumps({"pinned": sth, "sig_ok": True}, indent=2))
        return

    if args.cmd == "verify-inclusion":
        body = {"entry_hash": args.entry_hash}
        if args.tree_size is not None:
            body["tree_size"] = args.tree_size
        resp = post(args.log, args.api_key, "/v3/log:prove_inclusion", body)
        sth = resp["sth"]
        sig_ok = verify_sth_signature(sth)
        if not sig_ok:
            print(json.dumps({"ok": False, "reason":"sth_signature_invalid"}, indent=2))
            return
        root = bytes.fromhex(sth["root"])
        tree_size = int(sth["tree_size"])
        index = int(resp["index"])
        proof = [bytes.fromhex(hx) for hx in resp["proof"]]
        leaf = bytes.fromhex(args.entry_hash)  # leaf is entry_hash bytes
        ok = verify_inclusion(index, tree_size, leaf, proof, root)
        print(json.dumps({"ok": bool(ok), "tree_size": tree_size, "root": sth["root"], "index": index, "sig_ok": True}, indent=2))
        return

    if args.cmd == "verify-consistency":
        resp = post(args.log, args.api_key, "/v3/log:prove_consistency", {"from_size": args.from_size, "to_size": args.to_size})
        sth_from = resp["sth_from"]
        sth_to = resp["sth_to"]
        sig_ok_from = verify_sth_signature(sth_from)
        sig_ok_to = verify_sth_signature(sth_to)
        if not (sig_ok_from and sig_ok_to):
            print(json.dumps({"ok": False, "reason":"sth_signature_invalid"}, indent=2))
            return

        proof = [bytes.fromhex(hx) for hx in resp["proof"]]
        old_root = bytes.fromhex(sth_from["root"])
        new_root = bytes.fromhex(sth_to["root"])
        ok = verify_consistency(int(resp["from_size"]), int(resp["to_size"]), old_root, new_root, proof)
        print(json.dumps({
            "ok": bool(ok),
            "from_size": resp["from_size"],
            "to_size": resp["to_size"],
            "old_root": sth_from["root"],
            "new_root": sth_to["root"],
            "sig_ok": True
        }, indent=2))
        return

if __name__ == "__main__":
    main()
