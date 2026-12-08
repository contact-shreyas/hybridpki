"""Two-tier certificate authority (root -> intermediate) backed by `openssl ca`.

On-disk layout for one family (e.g. DATA_DIR/pqc):

    root/          key.pem cert.pem index.txt serial crlnumber newcerts/ ca.cnf crl.pem
    intermediate/  key.pem cert.pem index.txt serial crlnumber newcerts/ ca.cnf crl.pem

`index.txt` is OpenSSL's own certificate database, so revocation status and
CRLs are produced by OpenSSL itself rather than reimplemented here.
"""

from __future__ import annotations

import secrets
import tempfile
import threading
from dataclasses import dataclass
from pathlib import Path

from . import openssl
from .profiles import ALGORITHMS, FAMILIES, INTERMEDIATE_EXTENSIONS, leaf_extensions

CA_CONFIG_TEMPLATE = """\
[ ca ]
default_ca = CA_default

[ CA_default ]
dir               = {dir}
database          = $dir/index.txt
new_certs_dir     = $dir/newcerts
certificate       = $dir/cert.pem
private_key       = $dir/key.pem
serial            = $dir/serial
crlnumber         = $dir/crlnumber
default_md        = {digest}
default_days      = 365
default_crl_days  = 7
policy            = policy_cn
unique_subject    = no
copy_extensions   = none
email_in_dn       = no

[ policy_cn ]
commonName        = supplied
organizationName  = optional
"""

ORG = "HybridPKI Lab"


@dataclass
class IssuedCert:
    serial: str
    cert_pem: str
    info: dict


class CALayer:
    """One CA level (root or intermediate) inside a family directory."""

    def __init__(self, path: Path, digest: str):
        self.path = path
        self.digest = digest

    @property
    def key(self) -> Path:
        return self.path / "key.pem"

    @property
    def cert(self) -> Path:
        return self.path / "cert.pem"

    @property
    def config(self) -> Path:
        return self.path / "ca.cnf"

    @property
    def crl(self) -> Path:
        return self.path / "crl.pem"

    def exists(self) -> bool:
        return self.cert.exists() and self.key.exists()

    def prepare(self) -> None:
        (self.path / "newcerts").mkdir(parents=True, exist_ok=True)
        (self.path / "index.txt").touch()
        # Random starting serial: serials are unpredictable and unique per CA.
        start = secrets.randbits(63) | (1 << 62)
        for name in ("serial", "crlnumber"):
            f = self.path / name
            if not f.exists():
                f.write_text(f"{start:X}\n" if name == "serial" else "1000\n")
        self.config.write_text(CA_CONFIG_TEMPLATE.format(dir=self.path.as_posix(), digest=self.digest))

    def sign(self, csr_pem: bytes, extensions: str, days: int) -> bytes:
        with tempfile.TemporaryDirectory() as tmp:
            csr = Path(tmp) / "req.csr"
            ext = Path(tmp) / "ext.cnf"
            out = Path(tmp) / "cert.pem"
            csr.write_bytes(csr_pem)
            ext.write_text("[ ext ]\n" + extensions)
            openssl.run(
                [
                    "ca", "-config", str(self.config), "-batch", "-notext",
                    "-in", str(csr), "-out", str(out),
                    "-days", str(days), "-extfile", str(ext), "-extensions", "ext",
                ]
            )
            return out.read_bytes()

    def revoke(self, serial: str, reason: str) -> None:
        cert = self.path / "newcerts" / f"{serial.upper()}.pem"
        if not cert.exists():
            raise KeyError(serial)
        openssl.run(["ca", "-config", str(self.config), "-revoke", str(cert), "-crl_reason", reason])

    def gen_crl(self) -> bytes:
        openssl.run(["ca", "-config", str(self.config), "-gencrl", "-out", str(self.crl)])
        return self.crl.read_bytes()


class FamilyCA:
    """A root + intermediate hierarchy for one algorithm family."""

    def __init__(self, base_dir: Path, family: str):
        if family not in FAMILIES:
            raise ValueError(f"unknown family {family!r}")
        self.family = family
        self.algorithm = ALGORITHMS[FAMILIES[family]]
        self.dir = base_dir / family
        self.root = CALayer(self.dir / "root", self.algorithm.ca_digest)
        self.intermediate = CALayer(self.dir / "intermediate", self.algorithm.ca_digest)
        self._lock = threading.RLock()

    # ----- setup -------------------------------------------------------------
    def ensure(self) -> None:
        with self._lock:
            if self.root.exists() and self.intermediate.exists():
                return
            self._create()

    def _create(self) -> None:
        label = "Classical (ECDSA P-256)" if self.family == "classical" else "Post-Quantum (ML-DSA-65)"
        self.root.prepare()
        openssl.genpkey(list(self.algorithm.genpkey_args), self.root.key)
        openssl.run(
            [
                "req", "-x509", "-new", "-key", str(self.root.key),
                "-subj", f"/O={ORG}/CN={ORG} {label} Root CA",
                "-days", "3650",
                "-addext", "basicConstraints=critical,CA:true",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                "-out", str(self.root.cert),
            ]
        )
        self.intermediate.prepare()
        openssl.genpkey(list(self.algorithm.genpkey_args), self.intermediate.key)
        csr = openssl.make_csr(self.intermediate.key, f"/O={ORG}/CN={ORG} {label} Issuing CA")
        self.intermediate.cert.write_bytes(self.root.sign(csr, INTERMEDIATE_EXTENSIONS, 1825))
        self.root.gen_crl()
        self.intermediate.gen_crl()

    # ----- operations ----------------------------------------------------------
    def issue(self, csr_pem: bytes, profile: str, sans: list[str], days: int, crl_url: str) -> IssuedCert:
        with self._lock:
            cert = self.intermediate.sign(csr_pem, leaf_extensions(profile, sans, crl_url), days)
        info = openssl.cert_info(cert)
        return IssuedCert(serial=info["serial"], cert_pem=cert.decode(), info=info)

    def revoke(self, serial: str, reason: str) -> bytes:
        with self._lock:
            self.intermediate.revoke(serial, reason)
            return self.intermediate.gen_crl()

    def crl(self) -> bytes:
        with self._lock:
            return self.intermediate.gen_crl()

    def root_crl(self) -> bytes:
        with self._lock:
            return self.root.gen_crl()

    def chain_pem(self) -> str:
        """Intermediate followed by root, in the order TLS peers expect."""
        return self.intermediate.cert.read_text() + self.root.cert.read_text()
