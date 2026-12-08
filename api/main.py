"""HybridPKI REST API.

Run:  uvicorn api.main:app --host 0.0.0.0 --port 8000
"""

from __future__ import annotations

import json
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException, Query, Response
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from pki import __version__, lab, openssl
from pki.profiles import REVOCATION_REASONS
from pki.service import PKIService

Family = Literal["classical", "pqc"]


def build_service() -> PKIService:
    return PKIService(
        data_dir=Path(os.environ.get("DATA_DIR", "./data")),
        crl_base_url=os.environ.get("CRL_BASE_URL", "http://localhost:8000"),
    )


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.pki = build_service()
    app.state.pki.init()
    yield


app = FastAPI(
    title="HybridPKI",
    version=__version__,
    description="Private two-tier CA issuing classical (ECDSA P-256) and post-quantum (ML-DSA-65, FIPS 204) certificates.",
    lifespan=lifespan,
)


def pki() -> PKIService:
    return app.state.pki


class IssueRequest(BaseModel):
    family: Family = Field(description="'classical' (ECDSA P-256) or 'pqc' (ML-DSA-65)")
    profile: Literal["server", "client"]
    common_name: str | None = Field(None, description="Required when no CSR is given; the key is then generated server-side.")
    sans: list[str] = Field(default_factory=list, description="DNS names or IP addresses")
    csr_pem: str | None = Field(None, description="PEM CSR. If present the private key never leaves the client.")
    days: int = 90


class RenewRequest(BaseModel):
    days: int = 90


class RevokeRequest(BaseModel):
    reason: Literal[REVOCATION_REASONS] = "unspecified"  # type: ignore[valid-type]


def _call(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except KeyError:
        raise HTTPException(404, "certificate not found")
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    except openssl.OpenSSLError as exc:
        raise HTTPException(500, f"openssl error: {exc.stderr[-300:]}")


@app.get("/health")
def health():
    return {"status": "ok", "openssl": openssl.version(), "families": {"classical": "ecdsa-p256", "pqc": "ml-dsa-65"}}


@app.post("/certs", status_code=201)
def issue(req: IssueRequest):
    return _call(pki().issue, **req.model_dump())


@app.get("/certs")
def list_certs(family: Family | None = None, status: Literal["valid", "revoked", "superseded"] | None = None):
    return pki().store.list(family=family, status=status)


@app.get("/certs/{serial}")
def get_cert(serial: str, pem: bool = Query(False, description="include the certificate PEM")):
    cert = pki().store.get(serial, include_pem=pem)
    if not cert:
        raise HTTPException(404, "certificate not found")
    cert.pop("csr_pem", None)
    return cert


@app.post("/certs/{serial}/renew", status_code=201)
def renew(serial: str, req: RenewRequest | None = None):
    return _call(pki().renew, serial, days=(req.days if req else 90))


@app.post("/certs/{serial}/revoke")
def revoke(serial: str, req: RevokeRequest | None = None):
    return _call(pki().revoke, serial, reason=(req.reason if req else "unspecified"))


@app.get("/crl/{family}")
def crl(family: Family):
    """CRL of the family's issuing (intermediate) CA."""
    return Response(_call(pki().crl, family), media_type="application/x-pem-file")


@app.get("/crl/{family}/root")
def root_crl(family: Family):
    """CRL of the family's root CA (covers the intermediate)."""
    return Response(_call(pki().root_crl, family), media_type="application/x-pem-file")


@app.get("/ca/{family}/chain")
def chain(family: Family):
    return Response(pki().chain(family), media_type="application/x-pem-file")


@app.get("/ca/{family}/root")
def root(family: Family):
    return Response(pki().root(family), media_type="application/x-pem-file")


# ---------------------------------------------------------------------------
# Dashboard support
# ---------------------------------------------------------------------------
ROOT = Path(__file__).resolve().parent.parent
BENCH_FILE = Path(os.environ.get("BENCH_FILE", ROOT / "bench" / "results.json"))


@app.get("/api/stats")
def stats():
    return pki().store.stats()


@app.get("/api/events")
def events(limit: int = Query(50, ge=1, le=500)):
    return pki().store.events(limit)


@app.get("/api/ca")
def ca_info():
    return pki().ca_info()


@app.get("/crl/{family}/entries")
def crl_entries(family: Family):
    """Current issuing-CA CRL, parsed."""
    return _call(pki().crl_entries, family)


@app.get("/api/lab")
def lab_status():
    """Live handshake + HTTPS check against the nginx mTLS lab (when running under docker compose)."""
    return lab.status()


@app.get("/api/bench")
def bench():
    if not BENCH_FILE.exists():
        return {"available": False}
    return {"available": True, **json.loads(BENCH_FILE.read_text())}


@app.get("/", include_in_schema=False)
def index():
    return RedirectResponse("/ui/")


app.mount("/ui", StaticFiles(directory=ROOT / "dashboard", html=True), name="ui")
