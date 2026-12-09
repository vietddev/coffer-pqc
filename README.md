# Coffer

Coffer is a small file-sharing app that seals files **in the browser** before they are uploaded. The server stores ciphertext, public keys, and wrapped keys. It never receives a plaintext file or a private key.

It is a portfolio project: a plain React client, a FastAPI backend, Postgres, and S3-compatible storage, with the cryptographic choices written down so they can be explained in an interview.

Source: <https://github.com/vietddev/coffer-pqc>

## Why post-quantum

Someone who records ciphertext today can keep it until a cryptographically relevant quantum computer exists. That is the "harvest now, decrypt later" problem. A file key wrapped only with X25519 would become readable later, even if the wrapping was done correctly.

Coffer wraps each file key with a **hybrid**: ML-KEM-768 (a post-quantum key-encapsulation mechanism, FIPS 203) and X25519 (classical elliptic-curve Diffie-Hellman). The two shared secrets are combined with HKDF. The file stays confidential if **either** algorithm remains sound. An ML-DSA-65 signature (FIPS 204) lets the recipient check that the metadata and wrapped keys came from the sender's signing key.

The primitives come from audited libraries, not from code in this repo:

- AES-256-GCM, HKDF-SHA-256, and SHA-256: WebCrypto
- Argon2id: [`hash-wasm`](https://github.com/Daninet/hash-wasm)
- ML-KEM-768 and ML-DSA-65: [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum)
- X25519: [`@noble/curves`](https://github.com/paulmillr/noble-curves)

## Architecture

```mermaid
flowchart LR
  subgraph browser [Browser]
    UI[React app]
    Crypto[WebCrypto and noble]
  end
  subgraph vercel [One Vercel project]
    Static[Vite static files]
    API[FastAPI]
  end
  DB[(Neon Postgres)]
  Store[(R2 or MinIO)]

  UI --> Crypto
  UI -->|"JSON: public keys, wrapped keys, signatures"| API
  Crypto -->|"ciphertext via presigned URL"| Store
  API -->|"presigned URL and metadata"| UI
  API --> DB
  API -->|"sign upload and download URLs"| Store
```

The browser uploads and downloads ciphertext **directly** to object storage. FastAPI only mints a presigned URL. That stays under Vercel's request-body limit (about 4.5 MB) and means the API process never touches file bytes.

Vercel hosts the Vite app and the FastAPI app as two [services](https://vercel.com/docs/services) in one project. Services is in beta on every plan. Locally you do not need Vercel at all: Vite proxies `/api` to Uvicorn.

## Crypto flow

### Account keys

At signup the browser generates three key pairs and keeps the private halves:

| Purpose | Algorithm | Public size |
| --- | --- | --- |
| Receive wrapped file keys | ML-KEM-768 | 1184 bytes |
| Receive wrapped file keys | X25519 | 32 bytes |
| Sign file metadata | ML-DSA-65 | 1952 bytes |

The password is normalized with NFKC and stretched with Argon2id (19 MiB, 2 iterations, parallelism 1 — the OWASP floor). HKDF-SHA-256 then splits that master key:

- `coffer-auth-v1` → a 32-byte **login verifier**, sent to the server
- `coffer-kek-v1` → a 32-byte **key-encryption key** that never leaves the browser

The server bcrypt-hashes the verifier. It cannot turn that hash, or the verifier itself, back into the key-encryption key: HKDF outputs with different `info` strings are independent. The private keys are stored as one AES-256-GCM blob, with the email as additional authenticated data, so a blob cannot be silently moved to another account.

A new device logs in by fetching the salt, repeating the derivation, and decrypting the blob. The login endpoint returns the same error for an unknown email and a wrong password. The salt endpoint does too: unknown emails get a decoy salt (an HMAC of the address) and the standard parameters, so that request is not a user list. Signup still says when an email is taken, because it has to.

The client refuses KDF parameters below the published floor, so a hostile server cannot quietly weaken password stretching.

### A file

1. The browser asks for an upload slot. The server returns a file id, the sanitized filename, and a presigned PUT URL. Nothing is listed in the vault yet.
2. The browser encrypts the whole file with a random AES-256-GCM key. The file id is additional authenticated data, so ciphertext cannot be swapped onto a different record.
3. The file key is wrapped to the owner (and, when sharing, to each recipient):
   - ML-KEM-768 encapsulation to their public key
   - an ephemeral X25519 key exchanged with their X25519 public key
   - HKDF-SHA-256 over both shared secrets, salted with SHA-256 of the transcript (both ciphertexts, both public keys, file id, recipient id), info string `coffer-wrap-v1`
   - AES-256-GCM of the file key, additional data `fileId|recipientId`
4. The browser signs a canonical encoding of the filename, type, sizes, ciphertext hash, nonce, signer public key, and every wrap, sorted by recipient id. The signature is ML-DSA-65. Magic prefix: `COFFER1`.
5. Ciphertext goes to storage with PUT. The browser then posts the hash, nonce, signature, and wraps. The server checks lengths, checks that the signer key matches the account, checks that the object size matches, and only then marks the file ready.

Downloading reverses it: fetch the record, download the ciphertext, check the hash, rebuild the canonical message, verify the signature, unwrap with the local private keys, decrypt. The UI shows whether the signature verified, and whether the signing key still matches the owner's current account key. Removing someone's access deletes their wrap and stores a new signature over the remaining wraps. That does not recall a key they already unwrapped.

Files are capped at 50 MB of ciphertext. The whole file is held in memory. Chunked encryption is a later step, not a silent limitation of the protocol.

## Threat model

What Coffer is aiming at, and what it is not.

**The server is curious but not actively malicious.** It can see email addresses, filenames, content types, sizes, timestamps, who shared with whom, public keys, ciphertext, and wrapped keys. It cannot read files or private keys. Filenames are metadata on purpose; encrypting them too would need a different sharing UX.

**The server is malicious.** It can delete data, refuse service, or swap the public keys it shows to other people. A swapped signing key is visible: the vault fingerprint is SHA-256 of your three local public keys, and a download shows the signer fingerprint from the key inside the signature. Compare those out of band. There is no key-transparency log. The server also cannot produce a signature that verifies under a key you already know, because it does not have the ML-DSA private key.

**Your password is the root of the account.** Lose it and the key blob cannot be opened. There is no reset. A weak password can be guessed offline by someone who steals the database: they need Argon2id and then bcrypt, but a short password will still fall. Use 12 characters or more; the signup form requires that, and the server cannot, because it never sees the password.

**The browser is part of the trusted computing base.** Unlocked private keys are kept in `sessionStorage` so a refresh does not lock you out. Any script that runs in the origin can read them. The production headers set a strict Content-Security-Policy and the UI does not inject HTML. That reduces the chance; it does not remove it. JavaScript also cannot promise that key bytes are gone from the heap after logout.

**Quantum attackers** who only have the ciphertext and the wrapped keys still have to break ML-KEM-768 or the password wrapping on the private keys. X25519 covers the case where ML-KEM is the algorithm that fails. AES-256-GCM is not the part a quantum computer is expected to break first; Grover's algorithm does not bring AES-256 into practical range.

**Sharing is not forward-secret beyond the per-file key.** If a recipient's private key later leaks, every file ever wrapped to them can be opened. Revoking a share stops future downloads of the wrapped key. It does not reach into a machine that already decrypted the file.

**Presigned URLs** are bearer tokens for one object, for 15 minutes. Anyone who sees one can fetch that ciphertext. The ciphertext is still not the file.

The API does not verify ML-DSA signatures. Verification is what the recipient's browser does, which is the check that matters, and it keeps a post-quantum library off the server. A bad signature is stored if a client sends one, and the recipient sees "signature check failed".

## Local setup

You need Python 3.12, Node.js 22, and Docker (for Postgres and MinIO).

```bash
git clone https://github.com/vietddev/coffer-pqc.git
cd coffer-pqc

python -m venv .venv
source .venv/bin/activate
pip install -r backend/requirements.txt -r backend/requirements-dev.txt

cd frontend && npm ci && cd ..

cp .env.example .env
docker compose up -d
make migrate
```

In one terminal, with the virtualenv active:

```bash
make api
```

In another:

```bash
make web
```

Open <http://localhost:5173>. Create two accounts, upload a file as the first, share it to the second email, and download it from the second account. The row should say the signature verified.

The API reads `.env` from the repo root when Uvicorn is started in `backend/`. On startup in development it creates the bucket if it is missing. Current MinIO builds do not implement `PutBucketCors`, so `docker-compose.yml` sets `MINIO_API_CORS_ALLOW_ORIGIN` instead. That is what allows the browser on port 5173 to PUT ciphertext. The MinIO console is at <http://localhost:9001> (`minio` / `minioadmin`).

### Tests

```bash
make test    # pytest, then vitest
make lint
```

Backend tests use Postgres. They create a `coffer_test` database next to `coffer`, and they also apply the Alembic migration to a throwaway database and compare it to the SQLAlchemy models. Set `DATABASE_URL` if Postgres is not on `127.0.0.1:5432` with user `coffer`.

Frontend unit tests cover encrypt/decrypt, hybrid wrap and unwrap, a wrap moved to another file, ML-DSA verify, tampered signatures, and the split between the login verifier and the key-encryption key.

`npm run test:e2e` (from `frontend/`) runs the live path: signup, log in again so keys are decrypted from the blob, upload through a presigned URL, share, download, verify, decrypt, delete. It is skipped unless `VITE_E2E=1`, and it expects the API at `VITE_API_BASE` (default in CI: `http://127.0.0.1:8000`).

## Environment variables

See [`.env.example`](.env.example) for the full list and comments. The names the API reads:

| Variable | Role |
| --- | --- |
| `DATABASE_URL` | Postgres URL. `postgres://` and `postgresql://` are rewritten to `postgresql+psycopg://`. A host containing `-pooler` (Neon) uses a null pool and disables prepared statements. |
| `JWT_SECRET` | HMAC secret for login tokens. At least 32 characters. |
| `JWT_TTL_SECONDS` | Access token lifetime. Default 12 hours. |
| `BCRYPT_ROUNDS` | Cost of the server hash of the login verifier. Default 12. |
| `STORAGE_BACKEND` | `s3` or `memory`. |
| `S3_ENDPOINT_URL` | MinIO or R2 endpoint. |
| `S3_REGION` | `us-east-1` locally, `auto` on R2. |
| `S3_BUCKET` | Bucket name. |
| `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY` | Storage credentials. |
| `S3_ADDRESSING_STYLE` | `path` works for MinIO and R2. |
| `PRESIGN_TTL_SECONDS` | Lifetime of upload and download URLs. Default 900. |
| `MAX_UPLOAD_BYTES` | Ciphertext cap. Default 52428800. |
| `CORS_ORIGINS` | Comma-separated browser origins. |
| `ENV` | `development`, `test`, or `production`. Production refuses a placeholder `JWT_SECRET`. |
| `ENSURE_BUCKET` | Create the bucket and set CORS on startup. Default on, except when `ENV=production`. |

The frontend has no required build-time variables. It calls `/api` on the same origin. `VITE_API_BASE` overrides that for tests.

## Deploying

This repo is not deployed from here. The layout is ready for one Vercel project plus Neon and R2.

1. Create a Neon project. Copy the **pooled** connection string into Vercel as `DATABASE_URL` (`sslmode=require`). Run migrations yourself with the **direct** string, not the pooler:

   ```bash
   DATABASE_URL="postgresql+psycopg://...direct-host.../neondb?sslmode=require" \
     make migrate
   ```

   Alembic against a PgBouncer transaction pooler fails in confusing ways. The running API detects `-pooler` in the host and turns its SQLAlchemy pool off.

2. Create an R2 bucket and an API token that can read and write it. Set `S3_ENDPOINT_URL` to `https://<accountid>.r2.cloudflarestorage.com`, `S3_REGION=auto`, `S3_ADDRESSING_STYLE=path`, and the token's access key id and secret. Add a CORS rule on the bucket that allows `GET`, `PUT`, and `HEAD` from your site origin, with header `*` and exposed headers `ETag` and `Content-Length`. Presigned browser uploads fail without that.

3. In Vercel, import this repo. `vercel.json` builds `frontend/` as the static app and `backend/` (`app.main:app`) as the Python function, and routes `/api/*` to FastAPI and everything else to the SPA. Set `ENV=production`, a long `JWT_SECRET`, `BCRYPT_ROUNDS=12`, and `CORS_ORIGINS` to the production origin. Do not set `ENSURE_BUCKET` in production.

4. Deploy. Open `/api/health` and then the site. Signup derives Argon2id in the browser; the first click takes a moment on purpose.

Vercel Services is beta. If a project cannot enable it, the same FastAPI app is a normal ASGI entrypoint (`app.main:app` in `backend/app/main.py`) and the Vite build is a static `frontend/dist`. The local dev path does not depend on Services.

## Design notes

A few choices differ from a first sketch, on purpose:

- The password is never sent. Argon2id and the HKDF split happen in the browser, and the server only bcrypts the login verifier. Sending the password would let the server derive the key-encryption key.
- The two KEM shared secrets are not concatenated and used as an AES key. HKDF binds them to the transcript first. A wrap is then sealed with AES-GCM bound to the file id and the recipient id, so it cannot be moved.
- The server checks sizes and that the declared signer key matches the account. It does not check the ML-DSA signature. Recipients do.
- The signing key is stored on the file at upload time. Later downloads verify against that key, and warn if the account's current key is different.
- Unknown emails get a decoy KDF salt so the login form is not an account oracle. Registration still reports a taken email.
- Whole-file encryption and a 50 MB cap, instead of streaming chunks.
- Unshare deletes the wrapped key and re-signs. It is best-effort revocation.

## Roadmap

- A `liboqs-python` command-line client that speaks the same wrap and signature format, so a file can be opened without the browser.
- Chunked encryption for files that should not sit entirely in memory.
- Changing a password by re-encrypting the key blob under a new key-encryption key.
- A way to pin someone else's fingerprint, instead of only displaying it.
- Rate limits on signup, login, and sharing.

## Layout

```
backend/app        FastAPI app, SQLAlchemy models, Alembic migration
backend/tests      API tests against Postgres
frontend/src/crypto    Browser cryptography, with Vitest
frontend/src           React UI
vercel.json        Vite and FastAPI in one Vercel project
docker-compose.yml Postgres and MinIO for local development
```

API docs, when the server is running: <http://127.0.0.1:8000/api/docs>.
