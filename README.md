# HybridPKI: a private CA for classical and post-quantum certificates

[![CI](https://github.com/contact-shreyas/hybridpki/actions/workflows/ci.yml/badge.svg)](https://github.com/contact-shreyas/hybridpki/actions/workflows/ci.yml)
![OpenSSL](https://img.shields.io/badge/OpenSSL-3.5-blue)
![FIPS 204](https://img.shields.io/badge/ML--DSA-FIPS%20204-green)
![License](https://img.shields.io/badge/license-MIT-lightgrey)

HybridPKI is a working two-tier PKI that runs a **classical (ECDSA P-256)** and a **post-quantum (ML-DSA-65, FIPS 204)**
certificate hierarchy side by side. It handles the whole certificate lifecycle (issue, renew, revoke, CRL) through a
REST API. It also includes an mTLS lab that uses the certificates for real, over **hybrid `X25519MLKEM768`** key exchange.

The point is to show, end to end and measured, what migrating a PKI to post-quantum cryptography involves.

```
              ┌────────────────────── classical family ──────────────────────┐
              │  Root CA (ECDSA P-256, offline-style) ─► Issuing CA ─► leaves │
 FastAPI ───► │                                                              │ ──► CRLs, inventory (SQLite)
 /certs       │  Root CA (ML-DSA-65)                  ─► Issuing CA ─► leaves │
              └───────────────────── post-quantum family ────────────────────┘
                                                │ certificates
                                                ▼
   nginx (OpenSSL 3.5)   :8443  ML-DSA-65 chain + X25519MLKEM768, mutual TLS, CRL-checked
                         :8444  ECDSA P-256 chain + X25519        (the "before migration" state)
```

## What it shows

| Capability | How |
|---|---|
| Two-tier CA hierarchies | Root (`pathlen:0` issuing CA below it) per family, built on `openssl ca` with its own `index.txt` database |
| Post-quantum certificates | ML-DSA-65 root, issuing CA and leaf certificates; signature algorithm `ML-DSA-65` end to end |
| Lifecycle API | Issue from a CSR (private key never leaves the client) or server-side keygen, renew (old cert revoked as `superseded`), revoke with RFC 5280 reasons, CRLs for issuing and root CA |
| Policy enforcement | The PQC CA refuses non-ML-DSA CSRs, CSR self-signatures are verified, subject/SAN input is validated (no `-subj` injection), validity is capped at 398 days |
| mTLS over hybrid key exchange | nginx negotiates `X25519MLKEM768`, authenticates with ML-DSA on both sides, checks client certs against the CRL |
| Revocation that actually bites | The demo revokes the client cert through the API, nginx reloads the CRL, and the same client is rejected |
| Measured cost of PQC | Key, signature and certificate sizes, sign/verify throughput and full handshake latency, classical vs ML-DSA |

## Quick start

Requires Docker.

```bash
git clone https://github.com/contact-shreyas/hybridpki && cd hybridpki
make up        # API on http://localhost:8800/docs, mTLS lab on :8443 (PQC) and :8444 (classical)
make demo      # clean end-to-end run, output saved to docs/demo-output.txt
make test      # 26 tests inside the OpenSSL 3.5 image
make bench     # writes bench/results.md
```

Without `make`, run `docker compose up -d --build --wait api lab` and `bash demo/run_demo.sh`.
Set `API_PORT=9000` if port 8800 is taken.

## Demo output (real run, [`docs/demo-output.txt`](docs/demo-output.txt))

```text
===== 1. PQC endpoint (:8443) - TLS handshake (openssl s_client -brief) =====
Protocol version: TLSv1.3
Ciphersuite: TLS_AES_256_GCM_SHA384
Peer certificate: CN=lab-pqc, O=HybridPKI Lab
Signature type: mldsa65
Verification: OK
Negotiated TLS1.3 group: X25519MLKEM768

===== 2. PQC endpoint (:8443) - HTTP over mutual TLS (curl) =====
pqc endpoint | client=O=HybridPKI Lab,CN=demo-client-pqc | verify=SUCCESS | TLSv1.3 TLS_AES_256_GCM_SHA384 | group=X25519MLKEM768 (0x11ec)

===== 3. Classical endpoint (:8444) - TLS handshake =====
Peer certificate: CN=lab-classical, O=HybridPKI Lab
Signature type: ecdsa_secp256r1_sha256
Peer Temp Key: X25519, 253 bits

===== 5. PQC endpoint without a client certificate -> must be rejected =====
HTTP status: 400

===== 6. Revoke the PQC client certificate (470E2C1EFC6DB276) through the API =====
{"serial":"470E2C1EFC6DB276", ... "status":"revoked","revocation_reason":"keyCompromise"}

===== 7. PQC endpoint with the REVOKED client certificate -> must be rejected =====
HTTP status: 400
Body       : <title>400 The SSL certificate error</title>
```

## Benchmark: what ML-DSA costs (real numbers, [`bench/results.md`](bench/results.md))

OpenSSL 3.5.10, x86_64, Docker. Speed figures are single-threaded `openssl speed`.

| Algorithm | Public key (B) | Signature (B) | Self-signed cert (B) | Sign ops/s | Verify ops/s |
|---|---:|---:|---:|---:|---:|
| RSA-2048 | 294 | 256 | 773 | 2,162 | 72,480 |
| ECDSA P-256 | 91 | 71 | 378 | 57,342 | 18,027 |
| **ML-DSA-65** | **1,974** | **3,309** | **5,502** | 1,558 | 7,975 |

| mTLS endpoint | Chain | Key exchange | Avg full handshake |
|---|---|---|---:|
| :8444 classical | ECDSA P-256 | X25519 | 2.24 ms |
| :8443 post-quantum | ML-DSA-65 | X25519MLKEM768 | 2.97 ms |

What the numbers mean:
- **Size, not speed, is the main cost.** An ML-DSA-65 signature is 47× an ECDSA one and a certificate is about 15× larger.
  A TLS chain sends several of them, which is why certificate size matters for constrained links and why
  research such as KEMTLS and Merkle Tree Certificates exists.
- **Verification stays fast** (about 8k/s on one core), and the full post-quantum handshake costs **+0.73 ms** on loopback.
- On real networks, the larger certificates in the first flight can add round trips. That is not visible on loopback.

## API

Interactive docs are at `http://localhost:8800/docs`.

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/certs` | Issue: `{family: classical\|pqc, profile: server\|client, csr_pem? , common_name?, sans[], days}` |
| `GET` | `/certs?family=&status=` | Inventory |
| `GET` | `/certs/{serial}?pem=true` | One certificate |
| `POST` | `/certs/{serial}/renew` | Re-issue from the stored CSR; old cert revoked as `superseded` |
| `POST` | `/certs/{serial}/revoke` | `{reason: keyCompromise\|superseded\|...}` |
| `GET` | `/crl/{family}`, `/crl/{family}/root` | Issuing-CA and root CRLs (PEM) |
| `GET` | `/ca/{family}/chain`, `/ca/{family}/root` | Trust material |

Issuing an ML-DSA certificate from your own CSR, so the key never leaves your machine (needs OpenSSL 3.5+):

```bash
openssl genpkey -algorithm ML-DSA-65 -out device.key
openssl req -new -key device.key -subj "/CN=device-42" -out device.csr
curl -s localhost:8800/certs -H 'content-type: application/json' \
  -d "{\"family\":\"pqc\",\"profile\":\"client\",\"csr_pem\":$(jq -Rs . < device.csr)}" | jq -r .cert_pem
```

## Scan it with QScan

[**QScan**](https://github.com/contact-shreyas/qscan) is the companion crypto-discovery tool. Pointed at this lab, it
produces a CycloneDX CBOM and shows the migration as a before/after:

| | `lab:8444` (classical) | `lab:8443` (post-quantum) |
|---|---|---|
| Quantum-vulnerable assets | 5 | 0 |
| Readiness score | 29 / 100 | **100 / 100** |

## Design notes

- **Everything goes through the `openssl` CLI** ([`pki/openssl.py`](pki/openssl.py)), always called with an argument list and
  never through a shell. ECDSA and ML-DSA therefore share one code path, and revocation state and CRLs come from OpenSSL's
  own `index.txt` rather than being reimplemented.
- **ML-DSA needs `default_md = default`** in the CA config. ML-DSA signs the message directly, so forcing `sha256`
  like a classical CA config would fail.
- **nginx checks the whole chain against CRLs** (`X509_V_FLAG_CRL_CHECK_ALL`), so the lab publishes the root CRL
  next to the issuing-CA CRL. Leaving it out makes every client fail verification.
- **nginx has no name for the hybrid group yet** and prints `$ssl_curve` as `0x11ec`. A `map` translates it, using
  the IANA TLS Supported Groups registry.
- **Random 63-bit serials** per CA; each certificate is checked against a fresh CRL after revocation.

## Not production-ready (deliberately)

This is a lab: the API has no authentication, CA keys are unencrypted on a Docker volume instead of in an HSM, and
`POST /certs` without a CSR returns the generated private key (a demo convenience; use the CSR flow for anything real).

## Tests

`make test` runs 26 pytest tests inside the OpenSSL 3.5 image. They cover:
- both hierarchies verifying
- CSR issuance and key-type policy
- tampered CSRs
- injection attempts in subject and SAN fields
- revocation showing up in CRLs and failing `openssl verify -crl_check`
- renewal semantics
- every API endpoint

CI also runs the full demo and checks the hybrid group, the ML-DSA signature and both rejections.

## License

MIT
