"""Key algorithms, CA families and certificate profiles."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Algorithm:
    name: str
    genpkey_args: tuple[str, ...]
    # Digest used by `openssl ca`. ML-DSA signs the message directly (no
    # separate hash step), so it must use "default".
    ca_digest: str
    # Names OpenSSL prints as "Public Key Algorithm" for this key type.
    openssl_names: tuple[str, ...]
    quantum_safe: bool


ALGORITHMS: dict[str, Algorithm] = {
    "ecdsa-p256": Algorithm(
        "ecdsa-p256",
        ("-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"),
        "sha256",
        ("id-ecPublicKey",),
        False,
    ),
    "rsa-2048": Algorithm(
        "rsa-2048",
        ("-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"),
        "sha256",
        ("rsaEncryption",),
        False,
    ),
    "ml-dsa-65": Algorithm(
        "ml-dsa-65",
        ("-algorithm", "ML-DSA-65"),
        "default",
        ("ML-DSA-65",),
        True,
    ),
}

# A "family" is a full CA hierarchy (root -> intermediate -> leaves) that uses
# one signature algorithm end to end.
FAMILIES: dict[str, str] = {
    "classical": "ecdsa-p256",
    "pqc": "ml-dsa-65",
}

# CSR key types each family will accept. The classical CA also signs RSA leaves.
FAMILY_ACCEPTS: dict[str, tuple[str, ...]] = {
    "classical": ("ecdsa-p256", "rsa-2048"),
    "pqc": ("ml-dsa-65",),
}

PROFILES = ("server", "client")

REVOCATION_REASONS = (
    "unspecified",
    "keyCompromise",
    "CACompromise",
    "affiliationChanged",
    "superseded",
    "cessationOfOperation",
)


def leaf_extensions(profile: str, sans: list[str], crl_url: str) -> str:
    """Return an OpenSSL extension section for a leaf certificate."""
    if profile not in PROFILES:
        raise ValueError(f"unknown profile {profile!r}")
    eku = "serverAuth" if profile == "server" else "clientAuth"
    lines = [
        "basicConstraints = critical, CA:false",
        "keyUsage = critical, digitalSignature",
        f"extendedKeyUsage = {eku}",
        "subjectKeyIdentifier = hash",
        "authorityKeyIdentifier = keyid, issuer",
        f"crlDistributionPoints = URI:{crl_url}",
    ]
    if sans:
        lines.append("subjectAltName = " + ", ".join(sans))
    return "\n".join(lines) + "\n"


INTERMEDIATE_EXTENSIONS = (
    "basicConstraints = critical, CA:true, pathlen:0\n"
    "keyUsage = critical, keyCertSign, cRLSign\n"
    "subjectKeyIdentifier = hash\n"
    "authorityKeyIdentifier = keyid:always\n"
)
