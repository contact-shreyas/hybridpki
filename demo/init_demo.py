"""Issue the certificates the mTLS lab needs and write them to an output folder.

For each family it writes  <out>/<family>/
    root.pem      trust anchor
    server.crt    server leaf + intermediate (chain sent by nginx)
    server.key
    client.crt    client leaf + intermediate (chain sent by curl / s_client)
    client.key
    client.serial serial of the client cert (used by the revocation demo)
    crl.pem       intermediate CRL + root CRL (nginx checks the whole chain)

Usage:  python -m demo.init_demo --out /demo-out
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path

from pki.service import PKIService

SERVER_SANS = ["localhost", "lab", "127.0.0.1"]


def write_crls(svc: PKIService, family: str, folder: Path) -> None:
    (folder / "crl.pem").write_bytes(svc.crl(family) + svc.root_crl(family))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()

    svc = PKIService(Path(os.environ.get("DATA_DIR", "./data")), os.environ.get("CRL_BASE_URL", "http://api:8000"))
    svc.init()

    for family in ("classical", "pqc"):
        folder = args.out / family
        folder.mkdir(parents=True, exist_ok=True)
        if (folder / "server.crt").exists():
            print(f"[{family}] lab certificates already present, refreshing CRLs only")
            write_crls(svc, family, folder)
            continue

        intermediate = svc.cas[family].intermediate.cert.read_text()
        server = svc.issue(family=family, profile="server", common_name=f"lab-{family}", sans=SERVER_SANS, days=90)
        client = svc.issue(family=family, profile="client", common_name=f"demo-client-{family}", days=90)

        (folder / "root.pem").write_text(svc.root(family))
        (folder / "server.crt").write_text(server["cert_pem"] + intermediate)
        (folder / "server.key").write_text(server["key_pem"])
        (folder / "client.crt").write_text(client["cert_pem"] + intermediate)
        (folder / "client.key").write_text(client["key_pem"])
        (folder / "client.serial").write_text(client["serial"] + "\n")
        write_crls(svc, family, folder)
        print(f"[{family}] server {server['serial']} ({server['signature_alg']}), client {client['serial']}")


if __name__ == "__main__":
    main()
