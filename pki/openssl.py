"""Thin, explicit wrapper around the OpenSSL 3.5+ command line.

All PKI operations go through the `openssl` binary so that classical (ECDSA/RSA)
and post-quantum (ML-DSA) keys follow exactly the same code path. Arguments are
always passed as a list (never through a shell), so user input cannot inject
extra commands.
"""

from __future__ import annotations

import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path

OPENSSL = "openssl"


class OpenSSLError(RuntimeError):
    """Raised when an openssl command exits with a non-zero status."""

    def __init__(self, args: list[str], stderr: str):
        self.args_list = args
        self.stderr = stderr.strip()
        super().__init__(f"openssl {' '.join(args[:2])} failed: {self.stderr[-500:]}")


def run(args: list[str], *, input: bytes | None = None, cwd: Path | None = None) -> bytes:
    proc = subprocess.run(
        [OPENSSL, *args],
        input=input,
        capture_output=True,
        cwd=cwd,
        check=False,
    )
    if proc.returncode != 0:
        raise OpenSSLError(args, proc.stderr.decode(errors="replace"))
    return proc.stdout


def version() -> str:
    return run(["version"]).decode().strip()


def genpkey(genpkey_args: list[str], out: Path) -> None:
    run(["genpkey", *genpkey_args, "-out", str(out)])
    out.chmod(0o600)


def make_csr(key: Path, subject: str) -> bytes:
    return run(["req", "-new", "-key", str(key), "-subj", subject])


def csr_public_key_algorithm(csr_pem: bytes) -> str:
    text = run(["req", "-in", "/dev/stdin", "-noout", "-text"], input=csr_pem).decode()
    m = re.search(r"Public Key Algorithm:\s*(\S+)", text)
    if not m:
        raise OpenSSLError(["req"], "could not read public key algorithm from CSR")
    return m.group(1)


def verify_csr(csr_pem: bytes) -> None:
    """Raise OpenSSLError if the CSR self-signature does not verify."""
    run(["req", "-in", "/dev/stdin", "-noout", "-verify"], input=csr_pem)


def _parse_openssl_date(value: str) -> datetime:
    # e.g. "Dec  8 12:00:00 2027 GMT" (strptime collapses repeated spaces)
    return datetime.strptime(value.strip(), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)


def cert_info(cert_pem: bytes) -> dict:
    """Return serial, subject, validity and algorithms for a PEM certificate."""
    out = run(
        ["x509", "-noout", "-serial", "-subject", "-startdate", "-enddate", "-nameopt", "RFC2253"],
        input=cert_pem,
    ).decode()
    fields = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
    text = run(["x509", "-noout", "-text"], input=cert_pem).decode()
    sig = re.search(r"Signature Algorithm:\s*(\S+)", text)
    pub = re.search(r"Public Key Algorithm:\s*(\S+)", text)
    return {
        "serial": fields["serial"].strip().upper(),
        "subject": fields["subject"].strip(),
        "not_before": _parse_openssl_date(fields["notBefore"]),
        "not_after": _parse_openssl_date(fields["notAfter"]),
        "signature_algorithm": sig.group(1) if sig else "unknown",
        "public_key_algorithm": pub.group(1) if pub else "unknown",
    }


def verify_chain(cert: Path, root: Path, untrusted: Path | None = None, crl: Path | None = None) -> None:
    args = ["verify", "-CAfile", str(root)]
    if untrusted:
        args += ["-untrusted", str(untrusted)]
    if crl:
        args += ["-crl_check", "-CRLfile", str(crl)]
    run([*args, str(cert)])
