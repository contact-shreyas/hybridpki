"""Live status of the nginx mTLS lab, measured from inside the compose network.

For each endpoint it performs a real handshake with the demo client certificate
(`openssl s_client -brief`) and a real HTTPS request (`curl`), so the dashboard
shows what is negotiated right now, and whether a revoked client is rejected.
"""

from __future__ import annotations

import os
import re
import subprocess
import time
from pathlib import Path

ENDPOINTS = (
    {"family": "pqc", "port": 8443, "groups": "X25519MLKEM768:X25519", "label": "Post-quantum endpoint"},
    {"family": "classical", "port": 8444, "groups": "X25519:P-256", "label": "Classical endpoint"},
)


def _field(text: str, name: str) -> str | None:
    m = re.search(rf"^{re.escape(name)}:\s*(.+)$", text, re.M)
    return m.group(1).strip() if m else None


def check_endpoint(host: str, certs: Path, family: str, port: int, groups: str, timeout: float = 5.0) -> dict:
    d = certs / family
    result: dict = {"family": family, "endpoint": f"{host}:{port}", "reachable": False}
    if not (d / "client.crt").exists():
        result["error"] = "demo client certificate not found"
        return result
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            ["openssl", "s_client", "-connect", f"{host}:{port}", "-servername", "lab", "-groups", groups,
             "-cert", str(d / "client.crt"), "-key", str(d / "client.key"), "-CAfile", str(d / "root.pem"), "-brief"],
            input=b"", capture_output=True, timeout=timeout, check=False,
        )
    except subprocess.TimeoutExpired:
        result["error"] = "handshake timed out"
        return result
    elapsed = (time.perf_counter() - t0) * 1000
    out = (proc.stdout + proc.stderr).decode(errors="replace")
    if "Protocol version" not in out:
        result["error"] = out.strip().splitlines()[-1] if out.strip() else "handshake failed"
        return result
    group = _field(out, "Negotiated TLS1.3 group")
    temp_key = _field(out, "Peer Temp Key")
    result.update({
        "reachable": True,
        "protocol": _field(out, "Protocol version"),
        "cipher": _field(out, "Ciphersuite"),
        "key_exchange": group or (temp_key.split(",")[0] if temp_key else None),
        "server_signature": _field(out, "Signature type"),
        "peer_certificate": _field(out, "Peer certificate"),
        "verification": _field(out, "Verification"),
        "handshake_ms": round(elapsed, 1),
    })
    try:
        http = subprocess.run(
            ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", str(int(timeout)),
             "--cacert", str(d / "root.pem"), "--cert", str(d / "client.crt"), "--key", str(d / "client.key"),
             f"https://{host}:{port}/"],
            capture_output=True, timeout=timeout + 1, check=False,
        )
        code = http.stdout.decode().strip()
        result["client_auth_http_status"] = int(code) if code.isdigit() else None
    except (subprocess.TimeoutExpired, FileNotFoundError):
        result["client_auth_http_status"] = None
    serial_file = d / "client.serial"
    result["client_serial"] = serial_file.read_text().strip() if serial_file.exists() else None
    return result


def status() -> dict:
    host = os.environ.get("LAB_HOST")
    certs = Path(os.environ.get("LAB_CERTS", "/demo-out"))
    if not host or not certs.exists():
        return {"available": False, "reason": "lab not configured (set LAB_HOST and mount the demo certificates)"}
    return {"available": True, "endpoints": [
        {**check_endpoint(host, certs, e["family"], e["port"], e["groups"]), "label": e["label"]} for e in ENDPOINTS
    ]}
