"""Runs the shared language-neutral vectors (tests/vectors) through the Python SDK with a stub transport (SIMULATED)."""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

import pytest

from licenchain import (
    evaluate_verify_response, HttpResponse, LicenChainClient, LicenChainConfigError, TransportError, TransportTimeout, VerifyExpectation,
)

VECTORS = Path(__file__).resolve().parents[3] / "tests" / "vectors"
BASE = "https://sandbox.licenchain.example"
KEY = "synthetic-seller-api-key-0123456789"


def load(name: str) -> dict:
    return json.loads((VECTORS / name).read_text(encoding="utf-8"))


def body_for(response: dict, ok_body: dict, max_bytes: int) -> bytes:
    if response.get("oversize"):
        return b"x" * (max_bytes + 1)
    if "raw" in response:
        return response["raw"].encode("utf-8")
    if "json" in response:
        return json.dumps(response["json"]).encode("utf-8")
    body = {**ok_body, **response.get("bodyPatch", {})}
    for key in response.get("bodyRemove", []):
        body.pop(key, None)
    return json.dumps(body).encode("utf-8")


class Stub:
    def __init__(self, response: dict | None, transport: str | None, ok_body: dict) -> None:
        self.response, self.transport, self.ok_body, self.calls = response or {}, transport, ok_body, []

    def __call__(self, request, timeout, max_bytes):
        self.calls.append(request)
        if self.transport == "timeout":
            raise TransportTimeout()
        if self.transport == "network":
            raise TransportError("getaddrinfo failed for secret-host.example")
        headers = {"content-type": "application/json", **self.response.get("headers", {})}
        return HttpResponse(self.response.get("status", 200), headers, body_for(self.response, self.ok_body, max_bytes))


def expectation(raw: dict) -> VerifyExpectation:
    names = {"marketplaceId": "marketplace_id", "productRef": "product_ref", "assetId": "asset_id",
             "buyerOrganizationId": "buyer_organization_id", "licenceHolderId": "licence_holder_id"}
    return VerifyExpectation(**{names[k]: v for k, v in raw.items()})


VERIFY = load("verify.json")


@pytest.mark.parametrize("vector", VERIFY["cases"], ids=[c["name"] for c in VERIFY["cases"]])
def test_verify_vector(vector: dict) -> None:
    defaults = VERIFY["defaults"]
    data = {**defaults["input"], **vector.get("input", {})}
    stub = Stub(vector.get("response"), vector.get("transport"), defaults["okBody"])
    unauthorized = []

    def failing_provider() -> str:
        raise RuntimeError("secret store down")

    client = LicenChainClient(
        base_url=BASE, api_key=failing_provider if vector.get("transport") == "credential_error" else KEY,
        transport=stub, on_unauthorized=lambda: unauthorized.append(1),
        clock=lambda: datetime.fromisoformat(defaults["now"].replace("Z", "+00:00")))
    result = client.verify_licence(data["licenceKey"], expectation(data["expect"]))
    expected = vector["expected"]
    assert (result.outcome, result.reason) == (expected["outcome"], expected["reason"])
    if "field" in expected:
        assert result.field == expected["field"]
    if "retryAfterSeconds" in expected:
        assert result.retry_after_seconds == expected["retryAfterSeconds"]
    if "httpStatus" in expected:
        assert result.http_status == expected["httpStatus"]
    if expected.get("onUnauthorizedCalled"):
        assert unauthorized == [1]
    if expected.get("requestSent") is False or vector.get("transport") == "credential_error":
        assert stub.calls == []
        return
    assert len(stub.calls) == 1, "exactly one request, never retried implicitly"
    call = stub.calls[0]
    assert (call.method, call.url) == ("POST", f"{BASE}/api/integrations/v1/licenses/verify")
    assert call.headers["Authorization"] == f"Bearer {KEY}"
    sent = json.loads(call.body)
    assert list(sent) == ["licenceKey"]
    if "sentLicenceKey" in expected:
        assert sent["licenceKey"] == expected["sentLicenceKey"]
    assert KEY not in repr(result)


def test_client_validates_eagerly_and_repr_never_shows_the_key() -> None:
    client = LicenChainClient(base_url="http://127.0.0.1:8787", api_key=KEY, allow_insecure_loopback=True)
    assert KEY not in repr(client)
    for bad in ({"base_url": "http://10.0.0.5", "api_key": KEY, "allow_insecure_loopback": True},
                {"base_url": BASE, "api_key": KEY, "unknown_option": 1}):
        with pytest.raises((LicenChainConfigError, TypeError)):
            LicenChainClient(**bad)
    with pytest.raises(LicenChainConfigError):
        VerifyExpectation(marketplace_id="mp")


def test_evaluator_enforces_expectations_canonical_key_and_aware_clock() -> None:
    defaults = VERIFY["defaults"]
    body, key = defaults["okBody"], defaults["input"]["licenceKey"]
    expect = expectation(defaults["input"]["expect"])
    now = datetime.fromisoformat(defaults["now"].replace("Z", "+00:00"))
    with pytest.raises(LicenChainConfigError):
        evaluate_verify_response(body, key, {}, now)  # type: ignore[arg-type]
    with pytest.raises(LicenChainConfigError):
        evaluate_verify_response(body, key.upper(), expect, now)
    assert evaluate_verify_response(body, key, expect, now.replace(tzinfo=None)).reason == "clock_invalid"
    assert evaluate_verify_response(body, key, expect, now).allowed
