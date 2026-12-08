"""Classical vs post-quantum benchmark. Every number is measured, nothing is hardcoded.

Measures, for RSA-2048, ECDSA P-256 and ML-DSA-65:
  * public key, signature and self-signed certificate sizes (DER bytes)
  * sign / verify operations per second (`openssl speed`)
and, when the nginx lab is reachable, full mutual-TLS handshake latency for
  * classical endpoint (ECDSA chain + X25519)
  * post-quantum endpoint (ML-DSA chain + X25519MLKEM768)

Run inside the compose network:
  docker compose run --rm client python bench/bench.py --out bench/results.md
"""

from __future__ import annotations

import argparse
import json
import platform
import re
import socket
import statistics
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ALGS = {
    "RSA-2048": {"genpkey": ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"], "digest": ["-digest", "sha256"], "speed": "rsa2048"},
    "ECDSA P-256": {"genpkey": ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"], "digest": ["-digest", "sha256"], "speed": "ecdsap256"},
    "ML-DSA-65": {"genpkey": ["-algorithm", "ML-DSA-65"], "digest": [], "speed": "ML-DSA-65"},
}


def ossl(*args: str, input: bytes | None = None) -> bytes:
    return subprocess.run(["openssl", *args], input=input, capture_output=True, check=True).stdout


def sizes(name: str, spec: dict, tmp: Path) -> dict:
    key = tmp / f"{name}.key"
    ossl("genpkey", *spec["genpkey"], "-out", str(key))
    pub = ossl("pkey", "-in", str(key), "-pubout", "-outform", "DER")
    msg = tmp / "msg.bin"
    msg.write_bytes(b"HybridPKI benchmark message" * 4)
    sig = ossl("pkeyutl", "-sign", "-inkey", str(key), "-rawin", "-in", str(msg), *spec["digest"])
    cert = ossl("req", "-x509", "-new", "-key", str(key), "-subj", "/CN=bench", "-days", "1", "-outform", "DER")
    return {"pub": len(pub), "sig": len(sig), "cert": len(cert)}


def speed(spec: dict, seconds: int) -> tuple[float, float]:
    """Return (sign/s, verify/s) parsed from `openssl speed -mr` machine-readable output."""
    out = ossl("speed", "-seconds", str(seconds), "-mr", spec["speed"]).decode()
    if spec["speed"] == "rsa2048":
        m = re.search(r"^\+F2:\d+:2048:([\d.]+):([\d.]+)", out, re.M)
    elif spec["speed"] == "ecdsap256":
        m = re.search(r"^\+F4:\d+:256:([\d.]+):([\d.]+)", out, re.M)
    else:  # generic signature algorithms: +F10:<idx>:<keygen/s>:<sign/s>:<verify/s>
        m = re.search(r"^\+F10:\d+:[\d.]+:([\d.]+):([\d.]+)", out, re.M)
    if not m:
        raise RuntimeError(f"could not parse openssl speed output for {spec['speed']}")
    return float(m.group(1)), float(m.group(2))


def handshake_ms(port: int, family: str, certs: Path, seconds: int) -> float:
    """Average wall-clock time per full (non-resumed) mutual-TLS handshake."""
    out = ossl(
        "s_time", "-connect", f"lab:{port}", "-new", "-time", str(seconds),
        "-cert", str(certs / family / "client.crt"), "-key", str(certs / family / "client.key"),
        "-CAfile", str(certs / family / "root.pem"),
    ).decode()
    m = re.search(r"(\d+) connections in (\d+) real seconds", out)
    if not m or int(m.group(1)) == 0:
        raise RuntimeError("s_time produced no connections:\n" + out)
    return int(m.group(2)) * 1000 / int(m.group(1))


def lab_up() -> bool:
    try:
        socket.create_connection(("lab", 8443), timeout=2).close()
        return True
    except OSError:
        return False


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=Path("bench/results.md"))
    ap.add_argument("--seconds", type=int, default=3)
    ap.add_argument("--certs", type=Path, default=Path("/demo-out"))
    ap.add_argument("--rounds", type=int, default=7, help="alternating handshake rounds (median is reported)")
    args = ap.parse_args()

    rows = {}
    with tempfile.TemporaryDirectory() as t:
        for name, spec in ALGS.items():
            s = sizes(name, spec, Path(t))
            sign, verify = speed(spec, args.seconds)
            rows[name] = {**s, "sign": sign, "verify": verify}
            print(f"{name:12} pub={s['pub']:5} sig={s['sig']:5} cert={s['cert']:5}  sign/s={sign:9.0f} verify/s={verify:9.0f}")

    ecdsa = rows["ECDSA P-256"]
    mldsa = rows["ML-DSA-65"]
    lines = [
        "# Benchmark results",
        "",
        f"Measured {datetime.now(timezone.utc):%Y-%m-%d} with `{ossl('version').decode().strip()}` "
        f"on {platform.machine()} (Docker, Linux {platform.release()}). "
        f"`openssl speed` ran {args.seconds}s per algorithm, single thread.",
        "",
        "## Sizes and speed",
        "",
        "| Algorithm | Public key (B) | Signature (B) | Self-signed cert (B) | Sign ops/s | Verify ops/s |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for name, r in rows.items():
        lines.append(f"| {name} | {r['pub']:,} | {r['sig']:,} | {r['cert']:,} | {r['sign']:,.0f} | {r['verify']:,.0f} |")
    lines += [
        "",
        f"* ML-DSA-65 signatures are **{mldsa['sig'] / ecdsa['sig']:.0f}x** larger than ECDSA P-256 "
        f"({mldsa['sig']:,} vs {ecdsa['sig']} bytes) and public keys **{mldsa['pub'] / ecdsa['pub']:.0f}x** larger.",
        f"* ML-DSA-65 verification runs at {mldsa['verify'] / ecdsa['verify']:.2f}x the speed of ECDSA P-256; "
        f"signing at {mldsa['sign'] / ecdsa['sign']:.2f}x.",
    ]

    data = {
        "measured_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "openssl": ossl("version").decode().strip(),
        "platform": f"{platform.machine()} (Docker, Linux {platform.release()})",
        "speed_seconds": args.seconds,
        "algorithms": [{"name": n, "public_key_bytes": r["pub"], "signature_bytes": r["sig"], "cert_bytes": r["cert"],
                        "sign_per_s": round(r["sign"]), "verify_per_s": round(r["verify"])} for n, r in rows.items()],
        "handshakes": [],
    }

    if lab_up():
        # Alternate the two endpoints over several rounds and take the median, so background
        # load on the host hits both sides equally instead of skewing one measurement.
        rounds_c, rounds_p = [], []
        for _ in range(args.rounds):
            rounds_c.append(handshake_ms(8444, "classical", args.certs, 2))
            rounds_p.append(handshake_ms(8443, "pqc", args.certs, 2))
        hs_c, hs_p = statistics.median(rounds_c), statistics.median(rounds_p)
        data["handshake_rounds"] = {"classical_ms": [round(x, 2) for x in rounds_c], "pqc_ms": [round(x, 2) for x in rounds_p]}
        print(f"handshake classical={hs_c:.2f}ms pqc={hs_p:.2f}ms")
        data["handshakes"] = [
            {"endpoint": ":8444 classical", "chain": "ECDSA P-256", "key_exchange": "X25519", "ms": round(hs_c, 2)},
            {"endpoint": ":8443 post-quantum", "chain": "ML-DSA-65", "key_exchange": "X25519MLKEM768", "ms": round(hs_p, 2)},
        ]
        lines += [
            "",
            "## Full mutual-TLS handshake (nginx lab, container-to-container)",
            "",
            "| Endpoint | Certificate chain | Key exchange | Avg handshake (ms) |",
            "|---|---|---|---:|",
            f"| :8444 classical | ECDSA P-256 | X25519 | {hs_c:.2f} |",
            f"| :8443 post-quantum | ML-DSA-65 | X25519MLKEM768 | {hs_p:.2f} |",
            "",
            f"Hybrid post-quantum handshake overhead: **{hs_p - hs_c:+.2f} ms** per new connection "
            f"({(hs_p / hs_c - 1) * 100:+.0f}%). Median of {args.rounds} alternating 2-second rounds of "
            "`openssl s_time -new` (no session resumption), both ends on the same Docker host, so network latency is "
            "near zero and this isolates crypto + message-size cost.",
            "",
            f"Rounds (ms), classical: {', '.join(f'{x:.2f}' for x in rounds_c)}; post-quantum: {', '.join(f'{x:.2f}' for x in rounds_p)}",
        ]
    else:
        lines += ["", "_Handshake benchmark skipped: nginx lab not reachable._"]

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text("\n".join(lines) + "\n")
    args.out.with_suffix(".json").write_text(json.dumps(data, indent=2) + "\n")   # read by the dashboard
    print(f"wrote {args.out} and {args.out.with_suffix('.json')}")


if __name__ == "__main__":
    main()
