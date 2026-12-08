# Benchmark results

Measured 2026-12-08 with `OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026)` on x86_64 (Docker, Linux 6.6.87.2-microsoft-standard-WSL2). `openssl speed` ran 5s per algorithm, single thread.

## Sizes and speed

| Algorithm | Public key (B) | Signature (B) | Self-signed cert (B) | Sign ops/s | Verify ops/s |
|---|---:|---:|---:|---:|---:|
| RSA-2048 | 294 | 256 | 773 | 2,169 | 71,147 |
| ECDSA P-256 | 91 | 72 | 377 | 57,691 | 18,023 |
| ML-DSA-65 | 1,974 | 3,309 | 5,502 | 1,549 | 8,067 |

* ML-DSA-65 signatures are **46x** larger than ECDSA P-256 (3,309 vs 72 bytes) and public keys **22x** larger.
* ML-DSA-65 verification runs at 0.45x the speed of ECDSA P-256; signing at 0.03x.

## Full mutual-TLS handshake (nginx lab, container-to-container)

| Endpoint | Certificate chain | Key exchange | Avg handshake (ms) |
|---|---|---|---:|
| :8444 classical | ECDSA P-256 | X25519 | 1.43 |
| :8443 post-quantum | ML-DSA-65 | X25519MLKEM768 | 2.91 |

Hybrid post-quantum handshake overhead: **+1.48 ms** per new connection (+103%). Median of 7 alternating 2-second rounds of `openssl s_time -new` (no session resumption), both ends on the same Docker host, so network latency is near zero and this isolates crypto + message-size cost.

Rounds (ms), classical: 2.04, 1.43, 1.95, 1.42, 1.41, 1.45, 1.41; post-quantum: 2.91, 3.05, 2.89, 2.87, 2.90, 2.98, 2.92
