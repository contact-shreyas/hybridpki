import pytest

from pki.service import PKIService


@pytest.fixture(scope="session")
def service(tmp_path_factory) -> PKIService:
    svc = PKIService(tmp_path_factory.mktemp("pki"))
    svc.init()
    return svc
