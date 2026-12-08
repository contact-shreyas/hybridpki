# Benchmark results

Measured 2026-12-08 with `OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026)` on x86_64 (Docker, Linux 6.6.87.2-microsoft-standard-WSL2). `openssl speed` ran 3s per algorithm, single thread.

## Sizes and speed

| Algorithm | Public key (B) | Signature (B) | Self-signed cert (B) | Sign ops/s | Verify ops/s |
|---|---:|---:|---:|---:|---:|
| RSA-2048 | 294 | 256 | 773 | 2,162 | 72,480 |
| ECDSA P-256 | 91 | 71 | 378 | 57,342 | 18,027 |
| ML-DSA-65 | 1,974 | 3,309 | 5,502 | 1,558 | 7,975 |

* ML-DSA-65 signatures are **47x** larger than ECDSA P-256 (3,309 vs 71 bytes) and public keys **22x** larger.
* ML-DSA-65 verification runs at 0.44x the speed of ECDSA P-256; signing at 0.03x.

## Full mutual-TLS handshake (nginx lab, container-to-container)

| Endpoint | Certificate chain | Key exchange | Avg handshake (ms) |
|---|---|---|---:|
| :8444 classical | ECDSA P-256 | X25519 | 2.24 |
| :8443 post-quantum | ML-DSA-65 | X25519MLKEM768 | 2.97 |

Hybrid post-quantum handshake overhead: **+0.73 ms** per new connection (+33%). Measured with `openssl s_time -new` (no session resumption), both ends on the same Docker host, so network latency is near zero and this isolates crypto + message-size cost.
