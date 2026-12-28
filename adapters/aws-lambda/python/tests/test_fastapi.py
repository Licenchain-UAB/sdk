"""FastAPI reference tests with Starlette's TestClient (in-process ASGI). LicenChain is a stub transport (SIMULATED)."""
from __future__ import annotations

import hashlib
import hmac
import json
import time

import pytest

fastapi = pytest.importorskip("fastapi")
from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request, Response  # noqa: E402
from fastapi.responses import JSONResponse  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from licenchain import (  # noqa: E402
    HttpResponse, LicenceIssuedDecision, LicenceIssuedExpectation, LicenceIssuedHandler, LicenChainClient, LicenChainConfigError,
    StoredDelivery, VerifiedLicence, VerifyExpectation, classify_delivery,
)
from licenchain_aws_lambda import LicenceSubject  # noqa: E402
from licenchain_aws_lambda.fastapi import LicencePrivacyMiddleware, licence_dependency, licence_issued_endpoint  # noqa: E402
from starlette.exceptions import HTTPException as StarletteHTTPException  # noqa: E402

API_KEY = "synthetic-seller-api-key-0123456789"
SECRET = "whsec_synthetic_sandbox_signing_01"
MARKETPLACE = "698ad784db903867111a8a87"
KEY = "11155111:0x0c4022c08f664516cb7892b097763ddbb92ed1cf:{}".format
USERS = {"alice": 36, "bob": 37, "carol": 38}


def stub_licenchain(request, timeout, max_bytes) -> HttpResponse:
    key = json.loads(request.body)["licenceKey"]
    if key.endswith(":38"):
        return HttpResponse(503, {"content-type": "application/json"}, b'{"error":"verification_unavailable"}')
    revoked = key.endswith(":37")
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    return HttpResponse(200, {"content-type": "application/json"}, json.dumps({
        "schemaVersion": "1.0", "licenceKey": key, "issued": True, "valid": not revoked,
        "status": "revoked" if revoked else "active", "reason": None, "assetId": "example-workspace-pro",
        "transactionId": "6afad2b2dea727b4a2002a76", "marketplaceId": MARKETPLACE, "checkedAt": now,
        "validFrom": "2026-01-01T00:00:00Z", "validUntil": "2099-01-01T00:00:00Z", "revision": 3,
        "productRef": "example-workspace-pro", "buyerOrganizationId": None, "licenceHolderId": None}).encode())


async def resolve(request: Request) -> LicenceSubject | None:
    # Stand-in for the Seller's IAM (e.g. a verified session); the licence comes from our own records.
    user = request.headers.get("x-test-user")
    if user == "mallory":
        raise RuntimeError("IAM down")
    return LicenceSubject(KEY(USERS[user]), VerifyExpectation(MARKETPLACE, product_ref="example-workspace-pro")) if user in USERS else None


rows: dict[str, StoredDelivery] = {}  # test stand-in, NOT durable


async def accept(event) -> LicenceIssuedDecision:
    kind = classify_delivery(rows.get(event.event_id), event)
    if kind != "new":
        return LicenceIssuedDecision("duplicate") if kind == "duplicate" else LicenceIssuedDecision("conflict", "event_conflict")
    rows[event.event_id] = StoredDelivery(event.event_id, event.payload_digest)
    return LicenceIssuedDecision("accepted")


client = LicenChainClient(base_url="https://sandbox.licenchain.example", api_key=API_KEY, transport=stub_licenchain)
guard = licence_dependency(client=client, resolve=resolve, authorize=lambda lic, req: req.headers.get("x-seat") != "over")
app = FastAPI()
app.add_middleware(LicencePrivacyMiddleware)
gated = APIRouter(dependencies=[Depends(guard)])
feature = APIRouter()  # an ordinary feature router nested under the gated one


@gated.get("/workspace")
def workspace(licence: VerifiedLicence = Depends(guard)) -> dict:
    return {"licence": licence.licence_key}


@gated.get("/own-response")
def own_response() -> JSONResponse:
    return JSONResponse({"secret": "content"}, headers={"Cache-Control": "public, max-age=600", "CDN-Cache-Control": "max-age=600"})


@gated.get("/route-sets-public")
def route_sets_public(response: Response) -> dict:
    response.headers["Cache-Control"] = "public, max-age=600"
    return {"secret": "content"}


@gated.get("/route-raises")
def route_raises() -> dict:
    raise HTTPException(404, "missing", {"Cache-Control": "public, max-age=600"})


@feature.get("/nested")
def nested(response: Response) -> dict:
    response.headers["Cache-Control"] = "public, max-age=60"
    return {"secret": "content"}


class Gone(Exception):
    pass


@app.exception_handler(Gone)
async def gone(request: Request, exc: Gone) -> JSONResponse:
    return JSONResponse({"error": "gone"}, 410, headers={"Cache-Control": "public, max-age=60"})


@gated.get("/starlette-raises")
def starlette_raises() -> dict:
    raise StarletteHTTPException(404, headers={"Cache-Control": "public, max-age=60"})


@gated.get("/handler-builds")
def handler_builds() -> dict:
    raise Gone()


gated.include_router(feature)
app.include_router(gated)


app.add_api_route("/licenchain/events", licence_issued_endpoint(LicenceIssuedHandler(
    secrets=SECRET, expect=LicenceIssuedExpectation("sandbox", MARKETPLACE), accept=accept)), methods=["POST", "GET"])
http = TestClient(app)


def test_dependency_outcomes() -> None:
    ok = http.get("/workspace", headers={"x-test-user": "alice"})
    assert (ok.status_code, ok.json(), ok.headers["cache-control"]) == (200, {"licence": KEY(36)}, "private, no-store")
    denied = http.get("/workspace", headers={"x-test-user": "bob"})
    assert (denied.status_code, denied.json()["detail"]) == (403, {"error": "licence_denied", "reason": "revoked"})
    for headers, status in (({"x-test-user": "carol"}, 503), ({"x-test-user": "mallory"}, 503), ({}, 401),
                            ({"x-test-user": "alice", "x-seat": "over"}, 403)):
        response = http.get("/workspace", headers=headers)
        assert (response.status_code, response.headers["cache-control"]) == (status, "private, no-store")


@pytest.mark.parametrize("path", ["/own-response", "/route-sets-public", "/route-raises", "/nested", "/starlette-raises", "/handler-builds"])
def test_every_gated_response_is_private(path: str) -> None:
    response = http.get(path, headers={"x-test-user": "alice"})
    assert response.headers["cache-control"] == "private, no-store"
    assert "cdn-cache-control" not in response.headers


def test_missing_middleware_fails_closed_and_misuse_is_rejected() -> None:
    bare = FastAPI()

    @bare.get("/x")
    def x(licence: VerifiedLicence = Depends(guard)) -> dict:
        return {"licence": licence.licence_key}

    response = TestClient(bare).get("/x", headers={"x-test-user": "alice"})
    assert (response.status_code, response.headers["cache-control"]) == (503, "private, no-store")
    with pytest.raises(LicenChainConfigError):
        licence_issued_endpoint(LicenceIssuedHandler(secrets=SECRET, expect=LicenceIssuedExpectation("sandbox", MARKETPLACE),
                                                     accept=accept), blocking_accept=True)


def signed(occurred_at: str = "2027-03-02T08:59:58.123Z") -> tuple[bytes, dict]:
    tx = "6afad2b2dea727b4a2002a76"
    raw = json.dumps({
        "schemaVersion": "1.0", "eventId": f"evt_lc_licence_issued_{tx}", "type": "licence.issued", "occurredAt": occurred_at,
        "environment": "sandbox", "marketplaceId": MARKETPLACE, "externalOrderId": "order-2027-0001",
        "data": {"transactionId": tx, "assetId": "example-workspace-pro", "licenceKey": KEY(36), "chainId": 11155111,
                 "contractAddress": "0x0c4022c08f664516cb7892b097763ddbb92ed1cf", "tokenId": "36",
                 "mintTransactionHash": "0x" + "ab" * 32}}, separators=(",", ":")).encode()
    ts = str(int(time.time()))
    return raw, {"content-type": "application/json", "LC-Timestamp": ts, "LC-Event-Id": f"evt_lc_licence_issued_{tx}",
                 "LC-Signature": "v1=" + hmac.new(SECRET.encode(), f"{ts}.".encode() + raw, hashlib.sha256).hexdigest()}


def test_webhook_endpoint() -> None:
    raw, headers = signed()
    first = http.post("/licenchain/events", content=raw, headers=headers)
    assert (first.status_code, first.json()["duplicate"]) == (200, False)
    assert http.post("/licenchain/events", content=raw, headers=headers).json()["duplicate"] is True
    assert http.post("/licenchain/events", content=signed("2027-03-02T08:59:59.000Z")[0], headers=signed("2027-03-02T08:59:59.000Z")[1]).status_code == 409
    assert http.post("/licenchain/events", content=raw, headers={**headers, "LC-Signature": "v1=" + "0" * 64}).status_code == 401
    assert http.post("/licenchain/events", content=b"x" * (17 * 1024), headers=headers).status_code == 413
    assert http.get("/licenchain/events").status_code == 405
