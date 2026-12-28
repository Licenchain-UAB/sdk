"""Runs the shared Licensing Request create vectors through the Python SDK (SIMULATED transport)."""
from __future__ import annotations

import json
from datetime import datetime

import pytest
from test_verify_vectors import BASE, KEY, Stub, load

from licenchain import LicenChainClient, LicenChainConfigError, idempotency_key_for_order, new_idempotency_key

CREATE = load("licensing-request-create.json")


def client(vectors: dict, vector: dict, stub: Stub, calls: list) -> LicenChainClient:
    def failing_provider() -> str:
        raise RuntimeError("secret store down")

    return LicenChainClient(
        base_url=BASE, api_key=failing_provider if vector.get("transport") == "credential_error" else KEY,
        transport=stub, on_unauthorized=lambda: calls.append(1), timeout=5,
        clock=lambda: datetime.fromisoformat(vectors["defaults"]["now"].replace("Z", "+00:00")))


def check_common(result, expected: dict, unauthorized: list) -> None:
    assert result.outcome == expected["outcome"]
    for name, attr in (("reason", "reason"), ("httpStatus", "http_status"), ("retryAfterSeconds", "retry_after_seconds"),
                       ("code", "code"), ("existingRequestId", "existing_request_id")):
        if name in expected:
            assert getattr(result, attr) == expected[name], name
    if expected.get("onUnauthorizedCalled"):
        assert unauthorized == [1]
    assert KEY not in repr(result)


@pytest.mark.parametrize("vector", CREATE["cases"], ids=[c["name"] for c in CREATE["cases"]])
def test_create_vector(vector: dict) -> None:
    defaults = CREATE["defaults"]
    data = {**defaults["input"], **vector.get("inputPatch", {})}
    for key in vector.get("inputRemove", []):
        data.pop(key, None)
    stub, unauthorized = Stub(vector.get("response"), vector.get("transport"), defaults["createdBody"]), []
    result = client(CREATE, vector, stub, unauthorized).create_licensing_request(
        data, idempotency_key=defaults["idempotencyKey"])
    expected = vector["expected"]
    check_common(result, expected, unauthorized)
    if "requestId" in expected:
        assert result.request.request_id == expected["requestId"]
        assert result.request.onboarding_url not in repr(result)
    if "errorFields" in expected:
        assert [e.field for e in result.errors] == expected["errorFields"]
    if "errorCodes" in expected:
        assert [e.code for e in result.errors] == expected["errorCodes"]
    if expected.get("requestSent") is False or vector.get("transport") == "credential_error":
        assert stub.calls == []
        return
    assert len(stub.calls) == 1
    call = stub.calls[0]
    assert (call.method, call.url) == ("POST", f"{BASE}/api/integrations/v1/licensing-requests")
    assert call.headers["Idempotency-Key"] == defaults["idempotencyKey"]
    sent = json.loads(call.body)
    assert list(sent) == [k for k in data if k != "licenceCount" or expected.get("sentLicenceCount")]
    assert sent.get("licenceCount") == expected.get("sentLicenceCount")
    assert sent.get("return") == data.get("return"), "preserve exact optional URL/state or omit it"


def test_idempotency_keys_are_validated_before_sending() -> None:
    stub = Stub({"status": 201}, None, CREATE["defaults"]["createdBody"])
    c = LicenChainClient(base_url=BASE, api_key=KEY, transport=stub)
    for key in (None, "short", "has spaces in it!!", "x" * 129):
        with pytest.raises(LicenChainConfigError):
            c.create_licensing_request(CREATE["defaults"]["input"], idempotency_key=key)  # type: ignore[arg-type]
    assert stub.calls == []
    random = new_idempotency_key()
    assert len(random) == 43 and random != new_idempotency_key()
    # Same derivation as the TypeScript SDK (SHA-256, base64url): parity checked against a fixed value.
    assert idempotency_key_for_order("order-2027-0001") == CREATE["defaults"]["derivedIdempotencyKey"]
