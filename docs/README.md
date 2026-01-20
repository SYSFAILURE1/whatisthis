# Max-Fidelity Continuity Kit v2

Upgrades vs v1:
- **Range multiproof** endpoint (deduplicated sibling nodes across a range)
- **Transparency log consistency proof** endpoint (`/v2/log:prove_consistency`)

## Start services (FS mode)
```bash
cd docker
cp .env.example .env
# edit API_KEY
docker compose up object-store-fs transparency-log
```

## Start S3 mode demo (MinIO)
```bash
cd docker
cp .env.example .env
docker compose up minio object-store-s3
```

## Ingest a thread bundle (LLMThreadBundle.v1 -> chunks -> signed manifest -> log)
```bash
pip install -r docs/requirements.txt
python scripts/ingest_bundle.py   --bundle /path/to/thread.bundle.json   --object-store http://localhost:8788   --log http://localhost:8789   --api-key $API_KEY   --chunk-size 128   --keypair-out ./keys
```

Outputs `pointer_capsule.v2.json` next to your bundle, including:
- manifest_cid
- expected merkle_root
- inclusion checkpoint + previous_tree_size to enable consistency verification

## OpenAI Actions
Add two Actions in your Custom GPT:
- `openapi/actions_object_store.yaml` (base URL = your object store)
- `openapi/actions_transparency_log.yaml` (base URL = your log)
Auth: API key header `X-API-KEY`.

## Notes
- The current multiproof is deduplicated, but not yet an optimal minimal multiproof.
- Consistency proof generation is provided; proof-only verification can be upgraded next (RFC6962 full verifier).


## v3 upgrades (completion tier)
- Transparency log now issues a **Signed Tree Head (STH)** with Ed25519 signature.
- Inclusion proofs return an STH and can be verified **proof-only**.
- Consistency proofs return STHs for both sizes and can be verified **proof-only** (RFC6962-style).

Witness commands:
```bash
python scripts/witness.py --log http://localhost:8789 --api-key $API_KEY pin-sth
python scripts/witness.py --log http://localhost:8789 --api-key $API_KEY verify-inclusion --entry-hash <ENTRY_HASH>
python scripts/witness.py --log http://localhost:8789 --api-key $API_KEY verify-consistency --from-size 10 --to-size 11
```

## v4 upgrades
- Canonical JSON hardened (JCS-like; NaN/Infinity forbidden).
- Object store now serves **minimal contiguous range proofs** at `POST /v4/merkle:prove_range_minimal`.

## v5 upgrades: encryption-at-rest with verifiable commitments
- Chunks can be stored **encrypted** (AES-256-GCM) while maintaining integrity via:
  - CID over the encrypted envelope (tamper-evident)
  - plaintext commitment `sha256(plaintext)` stored in the envelope and referenced in manifest
- DEK (data encryption key) is **wrapped** for recipient(s) using X25519 ECDH + HKDF + AESGCM.
- Decryption is intended to happen **outside** the GPT runtime (local agent / CLI), then verified.

### Generate recipient keys (X25519)
```bash
python scripts/keygen_x25519.py
```

### Ingest with encryption
```bash
python scripts/ingest_bundle.py --encrypt   --recipient-x25519-pk-b64 keys/x25519_pk.b64   --bundle /path/to/thread.bundle.json   --object-store http://localhost:8788   --log http://localhost:8789   --api-key $API_KEY
```

### Decrypt a chunk locally (proof-of-life)
```bash
python scripts/decrypt_chunk.py   --object-store http://localhost:8788   --api-key $API_KEY   --manifest-cid <MANIFEST_CID>   --chunk-cid <CHUNK_CID>   --recipient-x25519-sk-b64 keys/x25519_sk.b64
```
