"""Runs the shared Request Status vectors through the Python SDK (SIMULATED transport)."""
from __future__ import annotations

import pytest
from test_licensing_requests import check_common, client
from test_verify_vectors import BASE, KEY, Stub, load

from licenchain import LicenChainClient, LicenChainConfigError

STATUS = load("licensing-request-status.json")


@pytest.mark.parametrize("vector", STATUS["cases"], ids=[c["name"] for c in STATUS["cases"]])
def test_status_vector(vector: dict) -> None:
    data = {**STATUS["defaults"]["input"], **vector.get("input", {})}
    stub, unauthorized = Stub(vector.get("response"), vector.get("transport"), STATUS["defaults"]["okBody"]), []
    result = client(STATUS, vector, stub, unauthorized).get_licensing_request_status(
        data["requestId"], expected_external_order_id=data["expectedExternalOrderId"])
    expected = vector["expected"]
    check_common(result, expected, unauthorized)
    if "status" in expected:
        assert result.request.status == expected["status"]
    if result.outcome == "found":
        assert (result.request.licence.licence_key if result.request.licence else None) == expected.get("licenceKey")
    if expected.get("requestSent") is False or vector.get("transport") == "credential_error":
        assert stub.calls == []
        return
    assert [(c.method, c.url, c.body) for c in stub.calls] == [
        ("GET", f"{BASE}/api/integrations/v1/licensing-requests/{data['requestId']}", None)]


def test_ids_are_validated_before_sending() -> None:
    stub = Stub({"status": 200}, None, STATUS["defaults"]["okBody"])
    c = LicenChainClient(base_url=BASE, api_key=KEY, transport=stub)
    for request_id in ("", "lreq_", "lreq_a/../../verify", "lreq_a?x=1", None):
        with pytest.raises(LicenChainConfigError):
            c.get_licensing_request_status(request_id)  # type: ignore[arg-type]
    for order in ("", "has spaces", 42):
        with pytest.raises(LicenChainConfigError):
            c.get_licensing_request_status("lreq_7Hc2mPq9", expected_external_order_id=order)  # type: ignore[arg-type]
    assert stub.calls == []
