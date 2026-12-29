"""Two synthetic sellers, one FastMCP integration. REAL local Streamable HTTP MCP; SIMULATED LicenChain and IAM.

Run from the checkout root after installing the SDK and MCP adapter (see examples/README.md).
All identities, records and credentials are synthetic. Nothing contacts a real service.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread

from mcp.server.auth.provider import AccessToken
from mcp.server.auth.settings import AuthSettings
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from starlette.testclient import TestClient

from licenchain import (
    CachedVerifier, FixedWindowRateLimiter, LicenChainClient, RevisionProtection,
    SQLiteRevisionStore, VerificationPolicy, VerifyExpectation,
)
from licenchain_mcp import LicenceSubject, access_token_resolver, protect_tool

# Synthetic server-side fixtures only. Production keys and reference secrets belong in your secret store.
KEY = "11155111:0x0c4022c08f664516cb7892b097763ddbb92ed1cf:36"
EXPECT = VerifyExpectation("synthetic-marketplace", product_ref="example-reports", asset_id="synthetic-asset",
                           buyer_organization_id="synthetic-buyer", licence_holder_id="synthetic-holder")
API_KEY = "synthetic-example-api-key"
REFERENCE_SECRET = b"synthetic-example-reference-secret-0123456789"
POLICY = VerificationPolicy(max_response_age_seconds=60, require_validity_dates=True, strict_json=True,
                            require_expected_identity_fields=True)


class Stub(BaseHTTPRequestHandler):
    """Synthetic Verify endpoint. Mutable fixture state is controlled by the local test driver only."""
    calls = 0
    revision = 3
    revoked = False
    unavailable = False

    def log_message(self, *_):
        pass  # do not log keys, request payloads or headers

    def do_POST(self):
        if self.path != "/api/integrations/v1/licenses/verify" or self.headers.get("Authorization") != f"Bearer {API_KEY}":
            self.send_error(404)
            return
        payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if payload != {"licenceKey": KEY}:
            self.send_error(400)
            return
        Stub.calls += 1
        now = datetime.now(timezone.utc)
        status = 503 if Stub.unavailable else 200
        body = {"error": "verification_unavailable"} if Stub.unavailable else {
            "schemaVersion": "1.0", "licenceKey": KEY, "issued": True, "valid": not Stub.revoked,
            "status": "revoked" if Stub.revoked else "active", "reason": None,
            "marketplaceId": EXPECT.marketplace_id, "productRef": EXPECT.product_ref, "assetId": EXPECT.asset_id,
            "transactionId": "synthetic-transaction", "buyerOrganizationId": EXPECT.buyer_organization_id,
            "licenceHolderId": EXPECT.licence_holder_id, "checkedAt": now.isoformat(),
            "validFrom": (now - timedelta(days=1)).isoformat(), "validUntil": (now + timedelta(days=1)).isoformat(),
            "revision": Stub.revision,
        }
        encoded = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)


class SyntheticIdentity:
    """Local stand-in for the seller's token verification, not production authentication."""
    async def verify_token(self, token: str):
        if token not in ("synthetic-reader", "synthetic-guest"):
            return None
        return AccessToken(token=token, client_id="synthetic-client", scopes=["tools"], subject=token)


def build_server(cache, tenant, pre_policy, post_policy, executed, binding_version=lambda: "v1"):
    """The same server/adapter code is used for both sellers; IAM policy and records are injected."""
    app = FastMCP(
        f"synthetic-{tenant}", token_verifier=SyntheticIdentity(), json_response=True,
        auth=AuthSettings(issuer_url="https://auth.example", resource_server_url="http://testserver/mcp",
                          required_scopes=["tools"], validate_token_resource=False),
        # In-process HTTP fixture only. Retain appropriate host/origin protections in a real server.
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    )

    def lookup(token):
        # A real seller looks up token.subject in trusted records, not in MCP tool arguments.
        return LicenceSubject(KEY, EXPECT, tenant=tenant, credential_version="v1",
                              binding=f"{token.subject}:{binding_version()}") if token.subject == "synthetic-reader" else None

    @app.tool()
    @protect_tool(verifier=cache, resolve=access_token_resolver(lookup), pre_authorize=pre_policy,
                  post_authorize=post_policy, error_policy="generic")
    def read_report() -> str:
        """A read-only synthetic tool."""
        executed.append(tenant)
        return "synthetic report"

    return app


def session(http):
    headers = {"Authorization": "Bearer synthetic-reader", "Accept": "application/json, text/event-stream",
               "Content-Type": "application/json"}
    response = http.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "synthetic", "version": "1"}}})
    response.raise_for_status()
    headers["mcp-session-id"] = response.headers["mcp-session-id"]
    http.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "method": "notifications/initialized"}).raise_for_status()
    sequence = 1

    def call():
        nonlocal sequence
        sequence += 1
        body = {"jsonrpc": "2.0", "id": sequence, "method": "tools/call",
                "params": {"name": "read_report", "arguments": {}}}
        response = http.post("/mcp", headers=headers, json=body)
        response.raise_for_status()
        result = response.json()["result"]
        return bool(result.get("isError")), result["content"][0]["text"]

    return call


def exercise(url, path):
    def new_cache():
        # Reopening the same store + scope + HMAC secret preserves the trusted revision floor.
        guard = RevisionProtection(environment="sandbox", reference_secret=REFERENCE_SECRET,
                                   store=SQLiteRevisionStore(path))
        client = LicenChainClient(base_url=url, api_key=API_KEY, allow_insecure_loopback=True,
                                  verification_policy=POLICY, revision_protection=guard,
                                  rate_limiter=FixedWindowRateLimiter(limit=100, window_seconds=60))
        return CachedVerifier(client, environment="sandbox", reference_secret=REFERENCE_SECRET,
                              credential_version="v1", verification_policy=POLICY)

    cache = new_cache()
    ran, checks = [], []
    permit_a = {"pre": False, "post": True, "change_binding": False, "epoch": "v1"}
    assignments_b = {"read_report"}

    def a_pre(subject, tool):
        checks.append("a-pre")
        return permit_a["pre"] and subject.tenant == "seller-a"

    def a_post(subject, licence, tool):
        checks.append("a-post")
        if permit_a["change_binding"]:
            permit_a["epoch"] = "v2"  # simulated trusted grant record changed during authorization
        return permit_a["post"] and subject.tenant == "seller-a"

    def b_pre(subject, tool):
        checks.append("b-pre")
        return tool in assignments_b

    def b_post(subject, licence, tool):
        checks.append("b-post")
        return tool in assignments_b and licence.product_ref == EXPECT.product_ref

    with TestClient(build_server(cache, "seller-a", a_pre, a_post, ran, lambda: permit_a["epoch"]).streamable_http_app()) as http:
        call = session(http)
        assert call()[0] and Stub.calls == 0 and ran == [] and checks == ["a-pre"]
        permit_a["pre"] = True
        assert call() == (False, "synthetic report") and Stub.calls == 1
        assert call() == (False, "synthetic report") and Stub.calls == 1  # bounded cache
        permit_a["post"] = False
        error, refusal = call()
        assert error and KEY not in refusal and Stub.calls == 1 and len(ran) == 2
        assert checks[-2:] == ["a-pre", "a-post"]
        print("seller A: pre-denial skips Verify; cache hit still revalidates IAM; post-denial blocks execution")
        permit_a["post"], permit_a["change_binding"] = True, True
        assert call()[0] and Stub.calls == 1 and len(ran) == 2
        print("seller A: changed trusted IAM binding blocks execution")
        permit_a["change_binding"] = False

    with TestClient(build_server(cache, "seller-b", b_pre, b_post, ran).streamable_http_app()) as http:
        assert session(http)() == (False, "synthetic report") and Stub.calls == 2  # independent tenant
        print("seller B: same tool and SDK; different policy and isolated cache")

    cache.clear()  # seller learns of a licence change; expire its local decisions
    Stub.revoked, Stub.revision = True, 4
    with TestClient(build_server(cache, "seller-a", a_pre, a_post, ran, lambda: permit_a["epoch"]).streamable_http_app()) as http:
        assert session(http)()[0] and Stub.calls == 3 and len(ran) == 3
    Stub.revoked, Stub.revision = False, 3  # a replayed older active revision
    with TestClient(build_server(new_cache(), "seller-a", a_pre, a_post, ran).streamable_http_app()) as http:
        assert session(http)()[0] and Stub.calls == 4 and len(ran) == 3
    print("restart: older active revision cannot restore a withdrawn licence")
    Stub.unavailable = True
    with TestClient(build_server(new_cache(), "seller-b", b_pre, b_post, ran).streamable_http_app()) as http:
        error, refusal = session(http)()
        assert error and KEY not in refusal and API_KEY not in refusal and len(ran) == 3
    print("unavailable: generic refusal; no protected work")
    assert KEY.encode() not in path.read_bytes(), "raw key must not be in durable revision state"


if __name__ == "__main__":
    with ThreadingHTTPServer(("127.0.0.1", 0), Stub) as server, TemporaryDirectory() as temp:
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            exercise(f"http://127.0.0.1:{server.server_port}", Path(temp) / "revisions.db")
        finally:
            server.shutdown()
            worker.join()
