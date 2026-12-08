"""Populate a running HybridPKI with realistic sample activity for the dashboard.

Usage (lab running):  python demo/seed_dashboard.py [--api http://localhost:8800]
Only uses the public REST API, standard library only.
"""

from __future__ import annotations

import argparse
import json
import urllib.request

CERTS = [
    ("pqc", "server", "api.internal", ["api.internal", "10.0.1.10"], 90),
    ("pqc", "server", "auth.internal", ["auth.internal"], 90),
    ("pqc", "server", "payments.internal", ["payments.internal"], 60),
    ("pqc", "client", "device-001", [], 30),
    ("pqc", "client", "device-002", [], 30),
    ("classical", "server", "legacy-erp.internal", ["legacy-erp.internal"], 25),
    ("classical", "server", "vpn.internal", ["vpn.internal", "10.0.0.1"], 180),
    ("classical", "client", "build-agent", [], 14),
]


def call(api: str, method: str, path: str, body: dict | None = None) -> dict:
    req = urllib.request.Request(api + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read())


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--api", default="http://localhost:8800")
    api = ap.parse_args().api.rstrip("/")
    issued = {}
    for family, profile, cn, sans, days in CERTS:
        c = call(api, "POST", "/certs", {"family": family, "profile": profile, "common_name": cn, "sans": sans, "days": days})
        issued[cn] = c["serial"]
        print(f"issued   {family:9} {profile:6} {cn:22} {c['serial']}")
    new = call(api, "POST", f"/certs/{issued['auth.internal']}/renew", {"days": 90})
    print(f"renewed  auth.internal -> {new['serial']}")
    call(api, "POST", f"/certs/{issued['device-002']}/revoke", {"reason": "keyCompromise"})
    print("revoked  device-002 (keyCompromise)")
    call(api, "POST", f"/certs/{issued['build-agent']}/revoke", {"reason": "cessationOfOperation"})
    print("revoked  build-agent (cessationOfOperation)")


if __name__ == "__main__":
    main()
