from pathlib import Path

import pytest

from pki import openssl


def _write(tmp_path: Path, name: str, data: str | bytes) -> Path:
    p = tmp_path / name
    p.write_bytes(data.encode() if isinstance(data, str) else data)
    return p


@pytest.mark.parametrize(
    "family, expected_alg",
    [("classical", "id-ecPublicKey"), ("pqc", "ML-DSA-65")],
)
def test_hierarchy_and_server_cert_verify(service, tmp_path, family, expected_alg):
    ca = service.cas[family]
    root_info = openssl.cert_info(ca.root.cert.read_bytes())
    inter_info = openssl.cert_info(ca.intermediate.cert.read_bytes())
    assert root_info["public_key_algorithm"] == expected_alg
    assert inter_info["public_key_algorithm"] == expected_alg

    res = service.issue(family=family, profile="server", common_name="svc.lab", sans=["svc.lab", "127.0.0.1"])
    assert res["public_key_alg"] == expected_alg
    assert res["status"] == "valid"
    assert res["sans"] == ["DNS:svc.lab", "IP:127.0.0.1"]
    assert "PRIVATE KEY" in res["key_pem"]

    leaf = _write(tmp_path, "leaf.pem", res["cert_pem"])
    openssl.verify_chain(leaf, root=ca.root.cert, untrusted=ca.intermediate.cert)


def test_pqc_chain_is_ml_dsa_signed(service):
    res = service.issue(family="pqc", profile="client", common_name="alice")
    assert res["signature_alg"] == "ML-DSA-65"


def test_external_csr_keeps_private_key_client_side(service, tmp_path):
    key = tmp_path / "k.pem"
    openssl.genpkey(["-algorithm", "ML-DSA-65"], key)
    csr = openssl.make_csr(key, "/CN=device-42").decode()
    res = service.issue(family="pqc", profile="client", csr_pem=csr)
    assert "key_pem" not in res
    assert "CN=device-42" in res["subject"]


def test_family_rejects_wrong_key_type(service, tmp_path):
    key = tmp_path / "ec.pem"
    openssl.genpkey(["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"], key)
    csr = openssl.make_csr(key, "/CN=wrong").decode()
    with pytest.raises(ValueError, match="only signs ml-dsa-65"):
        service.issue(family="pqc", profile="client", csr_pem=csr)


def test_classical_accepts_rsa_csr(service, tmp_path):
    key = tmp_path / "rsa.pem"
    openssl.genpkey(["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"], key)
    csr = openssl.make_csr(key, "/CN=legacy").decode()
    res = service.issue(family="classical", profile="client", csr_pem=csr)
    assert res["public_key_alg"] == "rsaEncryption"


def test_tampered_csr_rejected(service):
    with pytest.raises(ValueError, match="CSR"):
        service.issue(family="pqc", profile="client", csr_pem="-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n")


@pytest.mark.parametrize("cn", ["bad/CN=evil", "", "x" * 65, "a\nb"])
def test_invalid_common_name(service, cn):
    with pytest.raises(ValueError):
        service.issue(family="pqc", profile="client", common_name=cn)


def test_invalid_san_and_missing_server_san(service):
    with pytest.raises(ValueError, match="subjectAltName"):
        service.issue(family="pqc", profile="server", common_name="x", sans=["not a host"])
    with pytest.raises(ValueError, match="at least one"):
        service.issue(family="pqc", profile="server", common_name="x")


@pytest.mark.parametrize("family", ["classical", "pqc"])
def test_revocation_appears_in_crl(service, tmp_path, family):
    ca = service.cas[family]
    res = service.issue(family=family, profile="client", common_name="to-revoke")
    service.revoke(res["serial"], "keyCompromise")

    crl_text = openssl.run(["crl", "-noout", "-text"], input=service.crl(family)).decode()
    assert f"Serial Number: {res['serial']}" in crl_text
    assert "Key Compromise" in crl_text

    leaf = _write(tmp_path, "revoked.pem", res["cert_pem"])
    crls = _write(tmp_path, "crls.pem", service.crl(family) + service.root_crl(family))
    # Build a full trust bundle so -crl_check_all style checks have everything.
    with pytest.raises(openssl.OpenSSLError, match="certificate revoked"):
        openssl.verify_chain(leaf, root=ca.root.cert, untrusted=ca.intermediate.cert, crl=crls)

    assert service.store.get(res["serial"])["status"] == "revoked"
    with pytest.raises(ValueError, match="already revoked"):
        service.revoke(res["serial"], "keyCompromise")


def test_renew_issues_new_serial_and_supersedes_old(service):
    old = service.issue(family="pqc", profile="server", common_name="renew.lab", sans=["renew.lab"])
    new = service.renew(old["serial"], days=30)
    assert new["serial"] != old["serial"]
    assert new["sans"] == old["sans"]
    old_row = service.store.get(old["serial"])
    assert old_row["status"] == "superseded"
    assert old_row["replaced_by"] == new["serial"]
    crl_text = openssl.run(["crl", "-noout", "-text"], input=service.crl("pqc")).decode()
    assert f"Serial Number: {old['serial']}" in crl_text


def test_unknown_serial(service):
    with pytest.raises(KeyError):
        service.revoke("DEADBEEF")
    with pytest.raises(KeyError):
        service.renew("DEADBEEF")


def test_days_bounds(service):
    with pytest.raises(ValueError, match="days"):
        service.issue(family="pqc", profile="client", common_name="x", days=5000)
