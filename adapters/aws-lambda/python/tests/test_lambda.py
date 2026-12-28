"""Lambda adapter tests: real SDK and a real loopback HTTP LicenChain stand-in (SIMULATED responses, synthetic data).
The Lambda runtime itself is SIMULATED by invoking the handler with API Gateway v2 shaped events."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from licenchain import (
    HttpResponse, LicenceIssuedDecision, LicenceIssuedExpectation, LicenceIssuedHandler, LicenChainClient, LicenChainConfigError,
    StoredDelivery, VerifyExpectation, classify_delivery,
)
from licenchain_aws_lambda import CachedSecret, LicenceSubject, licence_issued_lambda, protect, secrets_manager_secret

API_KEY = "synthetic-seller-api-key-0123456789"
SECRET = "whsec_synthetic_sandbox_signing_01"
MARKETPLACE = "698ad784db903867111a8a87"
KEY = "11155111:0x0c4022c08f664516cb7892b097763ddbb92ed1cf:{}".format
USERS = {"alice": 36, "bob": 37, "carol": 38}
CALLS: list[str] = []


class LicenChain(BaseHTTPRequestHandler):
    def log_message(self, *args) -> None:
        pass

    def do_POST(self) -> None:  # noqa: N802
        key = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["licenceKey"]
        CALLS.append(key)
        if key.endswith(":38"):
            self._reply(429, {"error": "rate_limited"}, {"Retry-After": "30"})
            return
        revoked = key.endswith(":37")
        now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        self._reply(200, {"schemaVersion": "1.0", "licenceKey": key, "issued": True, "valid": not revoked,
                          "status": "revoked" if revoked else "active", "reason": None, "assetId": "example-workspace-pro",
                          "transactionId": "6afad2b2dea727b4a2002a76", "marketplaceId": MARKETPLACE, "checkedAt": now,
                          "validFrom": "2026-01-01T00:00:00Z", "validUntil": "2099-01-01T00:00:00Z", "revision": 3,
                          "productRef": "example-workspace-pro", "buyerOrganizationId": None, "licenceHolderId": None})

    def _reply(self, status: int, body: dict, headers: dict | None = None) -> None:
        data = json.dumps(body).encode()
        self.send_response(status)
        for k, v in {"Content-Type": "application/json", "Content-Length": str(len(data)), **(headers or {})}.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture(scope="module")
def client():
    server = ThreadingHTTPServer(("127.0.0.1", 0), LicenChain)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield LicenChainClient(base_url=f"http://127.0.0.1:{server.server_address[1]}", api_key=API_KEY,
                           allow_insecure_loopback=True)
    server.shutdown()


def event(user: str | None = None, seats_used: int = 1) -> dict:
    # Stand-in for an API Gateway JWT authorizer: the verified identity arrives in requestContext.
    claims = {"sub": user, "seats_used": seats_used} if user else None
    return {"requestContext": {"http": {"method": "GET"}, "authorizer": {"jwt": {"claims": claims}} if claims else {}}}


def resolve(evt) -> LicenceSubject | None:
    claims = ((evt.get("requestContext") or {}).get("authorizer") or {}).get("jwt", {}).get("claims")
    if not claims or claims["sub"] not in USERS:
        return None
    if claims["sub"] == "mallory":
        raise RuntimeError("IAM down")
    return LicenceSubject(KEY(USERS[claims["sub"]]), VerifyExpectation(MARKETPLACE, product_ref="example-workspace-pro"))


def test_protect_allowed_denied_unavailable_unauthenticated_and_policy(client) -> None:
    @protect(client=client, resolve=resolve, authorize=lambda licence, evt: evt["requestContext"]["authorizer"]["jwt"]["claims"]["seats_used"] <= 5)
    def handler(evt, context, licence):
        return {"statusCode": 200, "headers": {"Cache-Control": "public, max-age=600"}, "body": licence.licence_key}

    CALLS.clear()
    ok = handler(event("alice"), None)
    assert (ok["statusCode"], ok["body"], ok["headers"]["Cache-Control"]) == (200, KEY(36), "private, no-store")
    assert json.loads(handler(event("bob"), None)["body"]) == {"error": "licence_denied", "reason": "revoked"}
    limited = handler(event("carol"), None)
    assert (limited["statusCode"], limited["headers"]["Retry-After"]) == (503, "30")
    seats = handler(event("alice", seats_used=6), None)
    assert (seats["statusCode"], json.loads(seats["body"])) == (403, {"error": "not_authorized"})
    assert handler(event(), None)["statusCode"] == 401
    assert CALLS == [KEY(36), KEY(37), KEY(38), KEY(36)], "no LicenChain call without an IAM subject"


@pytest.mark.parametrize("returned", [
    {"statusCode": 200, "headers": {"cache-control": "public, max-age=600", "CDN-Cache-Control": "max-age=600",
                                    "Surrogate-Control": "max-age=600", "Expires": "Thu, 01 Jan 2099 00:00:00 GMT"}},
    {"statusCode": 200, "multiValueHeaders": {"Cache-Control": ["public, max-age=600"]}},
    {"secret": "content"},
    "plain text body",
])
def test_gated_responses_are_never_shared_cacheable(client, returned) -> None:
    response = protect(client=client, resolve=resolve)(lambda e, c, lic: returned)(event("alice"), None)
    assert response["statusCode"] == 200
    headers = {k.lower(): v for k, v in response["headers"].items()}
    assert headers["cache-control"] == "private, no-store"
    assert not {"cdn-cache-control", "surrogate-control", "expires"} & set(headers)
    if "multiValueHeaders" in response:
        assert response["multiValueHeaders"] == {"Cache-Control": ["private, no-store"]}
    if not isinstance(returned, dict) or "statusCode" not in returned:
        assert "content" in response["body"] or "plain" in response["body"]


def test_resolver_and_configuration_errors_never_grant_access(client) -> None:
    USERS["mallory"] = 36
    try:
        handler = protect(client=client, resolve=resolve)(lambda e, c, lic: {"statusCode": 200, "body": "granted"})
        assert handler(event("mallory"), None)["statusCode"] == 503
        broken = protect(client=lambda: (_ for _ in ()).throw(LicenChainConfigError("no key")), resolve=resolve)
        assert broken(lambda e, c, lic: {"statusCode": 200})(event("alice"), None)["statusCode"] == 503
    finally:
        del USERS["mallory"]
    with pytest.raises(LicenChainConfigError):
        protect(client=client, resolve=None)  # type: ignore[arg-type]


def signed(occurred_at: str = "2027-03-02T08:59:58.123Z", base64_body: bool = False) -> dict:
    tx = "6afad2b2dea727b4a2002a76"
    raw = json.dumps({
        "schemaVersion": "1.0", "eventId": f"evt_lc_licence_issued_{tx}", "type": "licence.issued",
        "occurredAt": occurred_at, "environment": "sandbox", "marketplaceId": MARKETPLACE, "externalOrderId": "order-2027-0001",
        "data": {"transactionId": tx, "assetId": "example-workspace-pro", "licenceKey": KEY(36), "chainId": 11155111,
                 "contractAddress": "0x0c4022c08f664516cb7892b097763ddbb92ed1cf", "tokenId": "36",
                 "mintTransactionHash": "0x" + "ab" * 32}}, separators=(",", ":")).encode()
    ts = str(int(time.time()))
    sig = hmac.new(SECRET.encode(), f"{ts}.".encode() + raw, hashlib.sha256).hexdigest()
    return {"requestContext": {"http": {"method": "POST"}}, "isBase64Encoded": base64_body,
            "body": base64.b64encode(raw).decode() if base64_body else raw.decode(),
            "headers": {"lc-timestamp": ts, "lc-signature": f"v1={sig}", "lc-event-id": f"evt_lc_licence_issued_{tx}"}}


def test_webhook_lambda_accepts_once_then_duplicate_conflict_and_rejects_forgery() -> None:
    rows: dict[str, StoredDelivery] = {}  # test stand-in, NOT durable (use DynamoDB with a conditional put)

    def accept(evt) -> LicenceIssuedDecision:
        kind = classify_delivery(rows.get(evt.event_id), evt)
        if kind != "new":
            return LicenceIssuedDecision("duplicate") if kind == "duplicate" else LicenceIssuedDecision("conflict", "event_conflict")
        rows[evt.event_id] = StoredDelivery(evt.event_id, evt.payload_digest)
        return LicenceIssuedDecision("accepted")

    handler = licence_issued_lambda(LicenceIssuedHandler(
        secrets=SECRET, expect=LicenceIssuedExpectation("sandbox", MARKETPLACE), accept=accept))
    first = handler(signed(), None)
    assert (first["statusCode"], json.loads(first["body"])["duplicate"]) == (200, False)
    assert json.loads(handler(signed(base64_body=True), None)["body"])["duplicate"] is True
    assert handler(signed("2027-03-02T08:59:59.000Z"), None)["statusCode"] == 409
    forged = signed()
    forged["headers"]["lc-signature"] = "v1=" + "0" * 64
    assert handler(forged, None)["statusCode"] == 401
    assert handler({**signed(), "isBase64Encoded": True, "body": "!!not base64!!"}, None)["statusCode"] == 503
    assert handler({**signed(), "requestContext": {"http": {"method": "GET"}}}, None)["statusCode"] == 405


def test_cached_secret_and_secrets_manager_provider() -> None:
    fetches: list[int] = []

    class FakeSecretsManager:  # stand-in for boto3's client; no AWS call
        def get_secret_value(self, SecretId: str) -> dict:  # noqa: N803 - boto3 API
            fetches.append(1)
            return {"SecretString": API_KEY}

    secret = secrets_manager_secret("licenchain/sandbox/api-key", client=FakeSecretsManager(), ttl_seconds=60)
    assert secret() == API_KEY and secret() == API_KEY and len(fetches) == 1
    secret.invalidate()
    assert secret() == API_KEY and len(fetches) == 2
    secret.invalidate_on_unauthorized()
    assert secret() == API_KEY and len(fetches) == 3
    secret.invalidate_on_unauthorized()
    assert secret() == API_KEY and len(fetches) == 3
    assert API_KEY not in repr(secret)
    with pytest.raises(LicenChainConfigError):
        CachedSecret(lambda: API_KEY, ttl_seconds=0)
    attempts: list[int] = []

    def failing() -> str:
        attempts.append(1)
        raise RuntimeError("throttled")

    flaky = CachedSecret(failing, failure_backoff_seconds=60)
    for _ in range(3):
        with pytest.raises(RuntimeError):
            flaky()
    assert len(attempts) == 1, "failures back off instead of hammering the secret store"
    slow_started, release = threading.Event(), threading.Event()
    slow = CachedSecret(lambda: (slow_started.set(), release.wait(5), API_KEY)[2], wait_seconds=0.2)
    worker = threading.Thread(target=slow)
    worker.start()
    slow_started.wait(5)
    with pytest.raises(TimeoutError):
        slow()
    slow.invalidate()  # never blocks behind a stuck fetch
    release.set()
    worker.join(5)


def test_unauthorized_refresh_cooldown_rotation_and_failure(monkeypatch) -> None:
    now, fetches, requests = 0.0, 0, 0
    store_key = API_KEY
    accepted = "synthetic-rotated-key-0123456789"
    fail = False
    monkeypatch.setattr("licenchain_aws_lambda.time.monotonic", lambda: now)

    def fetch_key() -> str:
        nonlocal fetches
        fetches += 1
        if fail:
            raise RuntimeError("store unavailable")
        return store_key

    def transport(request, timeout, limit):
        nonlocal requests
        requests += 1
        if request.headers["Authorization"] != f"Bearer {accepted}":
            return HttpResponse(401, {}, b'{"error":"unauthorized"}')
        payload = {"schemaVersion": "1.0", "licenceKey": KEY(36), "issued": True, "valid": True, "status": "active",
                   "reason": None, "assetId": "example-workspace-pro", "transactionId": "6afad2b2dea727b4a2002a76",
                   "marketplaceId": MARKETPLACE, "checkedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                   "validFrom": "2026-01-01T00:00:00Z", "validUntil": "2099-01-01T00:00:00Z", "revision": 3,
                   "productRef": "example-workspace-pro", "buyerOrganizationId": None, "licenceHolderId": None}
        return HttpResponse(200, {"Content-Type": "application/json"}, json.dumps(payload).encode())

    secret = CachedSecret(fetch_key)
    client = LicenChainClient(base_url="https://sandbox.example", api_key=secret,
                              on_unauthorized=secret.invalidate_on_unauthorized, transport=transport)

    def verify():
        return client.verify_licence(KEY(36), VerifyExpectation(MARKETPLACE, product_ref="example-workspace-pro"))

    for _ in range(10):
        assert verify().outcome == "unavailable"
    assert (fetches, requests) == (2, 10), "persistent 401 never retries the same request or repeatedly reads the store"
    store_key = accepted
    now = 59.999
    assert verify().outcome == "unavailable" and fetches == 2
    now = 60.0
    assert verify().outcome == "unavailable" and fetches == 2
    assert verify().outcome == "allowed" and fetches == 3
    accepted = "synthetic-next-rotation-0123456789"
    now, fail = 120.0, True
    assert verify().outcome == "unavailable"
    before = requests
    for _ in range(3):
        result = verify()
        assert (result.outcome, result.reason) == ("unavailable", "credential_unavailable")
    assert (fetches, requests) == (4, before), "failed refresh never serves stale Bearer"
    fail, store_key = False, accepted
    now += 5.0
    assert verify().outcome == "allowed" and fetches == 5
    secret.invalidate()
    assert secret() == accepted and fetches == 6, "manual invalidation remains explicit"
    with pytest.raises(LicenChainConfigError):
        CachedSecret(fetch_key, unauthorized_refresh_seconds=0)


def test_concurrent_unauthorized_refresh_is_single_flight(monkeypatch) -> None:
    now, reads = 0.0, 0
    monkeypatch.setattr("licenchain_aws_lambda.time.monotonic", lambda: now)
    started, release = threading.Event(), threading.Event()

    def fetch() -> str:
        nonlocal reads
        reads += 1
        started.set()
        assert release.wait(5)
        return API_KEY

    secret = CachedSecret(fetch, ttl_seconds=1)

    def caller() -> str:
        secret.invalidate_on_unauthorized()
        return secret()

    with ThreadPoolExecutor(max_workers=8) as pool:
        first = pool.submit(secret)
        assert started.wait(5)
        now = 2.0
        # A concurrent hook must not wait behind the remote read; all callers share this read.
        secret.invalidate_on_unauthorized()
        peers = [pool.submit(caller) for _ in range(20)]
        release.set()
        assert first.result(5) == API_KEY
        assert all(peer.result(5) == API_KEY for peer in peers)
    assert reads == 1
    secret.invalidate_on_unauthorized()
    assert secret() == API_KEY and reads == 1
    secret.invalidate()
    assert secret() == API_KEY and reads == 2


def test_delayed_unauthorized_refresh_starts_cooldown_on_read(monkeypatch) -> None:
    now, reads = 0.0, 0
    monkeypatch.setattr("licenchain_aws_lambda.time.monotonic", lambda: now)

    def fetch() -> str:
        nonlocal reads
        reads += 1
        return API_KEY

    secret = CachedSecret(fetch)
    secret()
    secret.invalidate_on_unauthorized()
    now = 120.0  # idle longer than the cooldown before consuming queued refresh
    secret()
    secret.invalidate_on_unauthorized()
    assert secret() == API_KEY and reads == 2
    now = 179.999
    secret.invalidate_on_unauthorized()
    assert secret() == API_KEY and reads == 2
    now = 180.0
    secret.invalidate_on_unauthorized()
    assert secret() == API_KEY and reads == 3
