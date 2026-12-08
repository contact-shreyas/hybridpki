import pytest
from fastapi.testclient import TestClient


@pytest.fixture(scope="module")
def client(tmp_path_factory, monkeypatch_module):
    monkeypatch_module.setenv("DATA_DIR", str(tmp_path_factory.mktemp("api")))
    from api.main import app

    with TestClient(app) as c:
        yield c


@pytest.fixture(scope="module")
def monkeypatch_module():
    mp = pytest.MonkeyPatch()
    yield mp
    mp.undo()


def test_health(client):
    body = client.get("/health").json()
    assert body["status"] == "ok"
    assert body["openssl"].startswith("OpenSSL 3.")


def test_issue_list_revoke_crl_flow(client):
    r = client.post("/certs", json={"family": "pqc", "profile": "server", "common_name": "api.lab", "sans": ["api.lab"]})
    assert r.status_code == 201, r.text
    cert = r.json()
    serial = cert["serial"]
    assert cert["signature_alg"] == "ML-DSA-65"
    assert cert["chain_pem"].count("BEGIN CERTIFICATE") == 2

    listed = client.get("/certs", params={"family": "pqc"}).json()
    assert any(c["serial"] == serial for c in listed)
    assert all("cert_pem" not in c for c in listed)

    got = client.get(f"/certs/{serial}", params={"pem": True}).json()
    assert got["cert_pem"].startswith("-----BEGIN CERTIFICATE-----")
    assert "csr_pem" not in got

    r = client.post(f"/certs/{serial}/revoke", json={"reason": "keyCompromise"})
    assert r.status_code == 200 and r.json()["status"] == "revoked"
    assert client.post(f"/certs/{serial}/revoke", json={"reason": "keyCompromise"}).status_code == 400

    crl = client.get("/crl/pqc")
    assert crl.status_code == 200
    assert "BEGIN X509 CRL" in crl.text
    assert "BEGIN X509 CRL" in client.get("/crl/pqc/root").text


def test_renew_via_api(client):
    cert = client.post("/certs", json={"family": "classical", "profile": "client", "common_name": "bob"}).json()
    r = client.post(f"/certs/{cert['serial']}/renew", json={"days": 30})
    assert r.status_code == 201
    assert r.json()["serial"] != cert["serial"]
    assert client.get(f"/certs/{cert['serial']}").json()["status"] == "superseded"


@pytest.mark.parametrize(
    "payload",
    [
        {"family": "rsa", "profile": "server", "common_name": "x"},
        {"family": "pqc", "profile": "server", "common_name": "x"},  # no SAN
        {"family": "pqc", "profile": "client", "common_name": "a/CN=b"},
        {"family": "pqc", "profile": "client"},
    ],
)
def test_bad_requests(client, payload):
    assert client.post("/certs", json=payload).status_code in (400, 422)


def test_not_found(client):
    assert client.get("/certs/ABCDEF").status_code == 404
    assert client.post("/certs/ABCDEF/revoke").status_code == 404
    assert client.get("/crl/unknown").status_code == 422


def test_ca_endpoints(client):
    assert client.get("/ca/pqc/chain").text.count("BEGIN CERTIFICATE") == 2
    assert client.get("/ca/classical/root").text.count("BEGIN CERTIFICATE") == 1
