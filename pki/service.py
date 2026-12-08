"""High-level PKI operations used by the API, the demo and the tests."""

from __future__ import annotations

import ipaddress
import re
import tempfile
from pathlib import Path

from . import openssl
from .ca import ORG, FamilyCA
from .profiles import ALGORITHMS, FAMILIES, FAMILY_ACCEPTS, PROFILES, REVOCATION_REASONS
from .store import CertStore

CN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 .\-_]{0,63}$")
DNS_RE = re.compile(r"^(\*\.)?[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
MAX_DAYS = 398  # CA/Browser Forum limit for public TLS certs; a sensible cap here too.


def _algorithm_for_openssl_name(name: str) -> str | None:
    for key, alg in ALGORITHMS.items():
        if name in alg.openssl_names:
            return key
    return None


def normalise_sans(sans: list[str]) -> list[str]:
    out = []
    for raw in sans:
        value = raw.strip()
        try:
            out.append(f"IP:{ipaddress.ip_address(value)}")
            continue
        except ValueError:
            pass
        if not DNS_RE.match(value):
            raise ValueError(f"invalid subjectAltName {raw!r}")
        out.append(f"DNS:{value.lower()}")
    return out


class PKIService:
    def __init__(self, data_dir: Path, crl_base_url: str = "http://localhost:8000"):
        self.data_dir = Path(data_dir)
        self.crl_base_url = crl_base_url.rstrip("/")
        self.cas = {family: FamilyCA(self.data_dir, family) for family in FAMILIES}
        self.store = CertStore(self.data_dir / "inventory.db")

    def init(self) -> None:
        for ca in self.cas.values():
            ca.ensure()

    def _ca(self, family: str) -> FamilyCA:
        if family not in self.cas:
            raise ValueError(f"family must be one of {sorted(self.cas)}")
        return self.cas[family]

    # ------------------------------------------------------------------
    def issue(
        self,
        *,
        family: str,
        profile: str,
        common_name: str | None = None,
        sans: list[str] | None = None,
        csr_pem: str | None = None,
        days: int = 90,
    ) -> dict:
        ca = self._ca(family)
        if profile not in PROFILES:
            raise ValueError(f"profile must be one of {list(PROFILES)}")
        if not 1 <= days <= MAX_DAYS:
            raise ValueError(f"days must be between 1 and {MAX_DAYS}")
        san_list = normalise_sans(sans or [])
        if profile == "server" and not san_list:
            raise ValueError("server certificates need at least one subjectAltName")

        key_pem = None
        if csr_pem:
            csr = csr_pem.encode()
            try:
                openssl.verify_csr(csr)
                key_alg = _algorithm_for_openssl_name(openssl.csr_public_key_algorithm(csr))
            except openssl.OpenSSLError as exc:
                raise ValueError("CSR could not be parsed or its signature is invalid") from exc
            if key_alg not in FAMILY_ACCEPTS[family]:
                raise ValueError(
                    f"the {family} CA only signs {', '.join(FAMILY_ACCEPTS[family])} keys (CSR has {key_alg or 'unknown'})"
                )
        else:
            if not common_name or not CN_RE.match(common_name):
                raise ValueError("common_name is required (letters, digits, space . - _; max 64 chars)")
            # Demo convenience: generate the key server-side and return it once.
            with tempfile.TemporaryDirectory() as tmp:
                key = Path(tmp) / "leaf.key"
                openssl.genpkey(list(ca.algorithm.genpkey_args), key)
                csr = openssl.make_csr(key, f"/O={ORG}/CN={common_name}")
                key_pem = key.read_text()

        issued = ca.issue(csr, profile, san_list, days, f"{self.crl_base_url}/crl/{family}")
        self.store.add(
            family=family, profile=profile, sans=san_list,
            csr_pem=csr.decode(), cert_pem=issued.cert_pem, info=issued.info,
        )
        result = {
            **self.store.get(issued.serial),
            "cert_pem": issued.cert_pem,
            "chain_pem": ca.chain_pem(),
        }
        if key_pem:
            result["key_pem"] = key_pem
        return result

    def renew(self, serial: str, days: int = 90) -> dict:
        """Re-issue from the stored CSR, then revoke the old cert as superseded."""
        old = self.store.get(serial, include_pem=True)
        if not old:
            raise KeyError(serial)
        if old["status"] != "valid":
            raise ValueError(f"certificate {serial} is {old['status']} and cannot be renewed")
        ca = self._ca(old["family"])
        issued = ca.issue(
            old["csr_pem"].encode(), old["profile"], old["sans"], days, f"{self.crl_base_url}/crl/{old['family']}"
        )
        self.store.add(
            family=old["family"], profile=old["profile"], sans=old["sans"],
            csr_pem=old["csr_pem"], cert_pem=issued.cert_pem, info=issued.info,
        )
        ca.revoke(old["serial"], "superseded")
        self.store.mark_revoked(old["serial"], "superseded", status="superseded", replaced_by=issued.serial)
        return {**self.store.get(issued.serial), "cert_pem": issued.cert_pem, "chain_pem": ca.chain_pem()}

    def revoke(self, serial: str, reason: str = "unspecified") -> dict:
        if reason not in REVOCATION_REASONS:
            raise ValueError(f"reason must be one of {list(REVOCATION_REASONS)}")
        cert = self.store.get(serial)
        if not cert:
            raise KeyError(serial)
        if cert["status"] != "valid":
            raise ValueError(f"certificate {serial} is already {cert['status']}")
        self._ca(cert["family"]).revoke(cert["serial"], reason)
        self.store.mark_revoked(cert["serial"], reason)
        return self.store.get(serial)

    def crl(self, family: str) -> bytes:
        return self._ca(family).crl()

    def root_crl(self, family: str) -> bytes:
        return self._ca(family).root_crl()

    def chain(self, family: str) -> str:
        return self._ca(family).chain_pem()

    def root(self, family: str) -> str:
        return self._ca(family).root.cert.read_text()
