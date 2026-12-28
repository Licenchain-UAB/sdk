"""REAL MCP protocol test: an official-SDK FastMCP server and ClientSession over in-memory streams.
LicenChain is a SIMULATED stub transport with synthetic data; no network, no credentials."""
from __future__ import annotations

import contextvars
import json
import time

import anyio
import pytest
from mcp.server.fastmcp import FastMCP
from mcp.shared.memory import create_connected_server_and_client_session

from licenchain import HttpResponse, LicenChainClient, LicenChainConfigError, VerifyExpectation
from licenchain_mcp import LicenceSubject, access_token_resolver, protect_tool

MARKETPLACE = "698ad784db903867111a8a87"
KEY = "11155111:0x0c4022c08f664516cb7892b097763ddbb92ed1cf:{}".format
USERS = {"alice": 36, "bob": 37, "carol": 38}
CALLER: contextvars.ContextVar[str | None] = contextvars.ContextVar("caller", default=None)
VERIFIED: list[str] = []
RAN: list[str] = []


def stub_licenchain(request, timeout, max_bytes) -> HttpResponse:
    key = json.loads(request.body)["licenceKey"]
    VERIFIED.append(key)
    if key.endswith(":38"):
        return HttpResponse(503, {"content-type": "application/json"}, b'{"error":"verification_unavailable"}')
    revoked = key.endswith(":37")
    return HttpResponse(200, {"content-type": "application/json"}, json.dumps({
        "schemaVersion": "1.0", "licenceKey": key, "issued": True, "valid": not revoked,
        "status": "revoked" if revoked else "active", "reason": None, "assetId": "example-architecture-tools",
        "transactionId": "6afad2b2dea727b4a2002a76", "marketplaceId": MARKETPLACE,
        "checkedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "validFrom": "2026-01-01T00:00:00Z",
        "validUntil": "2099-01-01T00:00:00Z", "revision": 3, "productRef": "example-architecture-tools",
        "buyerOrganizationId": None, "licenceHolderId": None}).encode())


def resolve() -> LicenceSubject | None:
    # Stand-in for the server's verified identity (HTTP transports: see access_token_resolver).
    user = CALLER.get()
    if user == "mallory":
        raise RuntimeError("IAM down")
    return LicenceSubject(KEY(USERS[user]), VerifyExpectation(MARKETPLACE, product_ref="example-architecture-tools")) if user in USERS else None


client = LicenChainClient(base_url="https://sandbox.licenchain.example", api_key="synthetic-seller-api-key-0123456789",
                          transport=stub_licenchain)
server = FastMCP("synthetic-architecture-tools")


@server.tool()
@protect_tool(client=client, resolve=resolve, authorize=lambda licence, tool: tool != "admin_export" or CALLER.get() == "alice")
async def impact_report(element: str) -> str:
    """Synthetic protected tool."""
    RAN.append(element)
    return f"impact of {element}"


@server.tool()
@protect_tool(client=client, resolve=resolve, authorize=lambda licence, tool: False, tool_name="admin_export")
def admin_export() -> str:
    """Synthetic tool your policy refuses."""
    RAN.append("admin_export")
    return "exported"


async def call(user: str | None, tool: str, arguments: dict | None = None):
    token = CALLER.set(user)
    try:
        async with create_connected_server_and_client_session(server) as session:
            listed = {t.name: t for t in (await session.list_tools()).tools}
            assert listed["impact_report"].inputSchema["required"] == ["element"], "the input schema survives the decorator"
            result = await session.call_tool(tool, arguments or {})
            return result.isError, result.content[0].text
    finally:
        CALLER.reset(token)


@pytest.mark.anyio
@pytest.mark.parametrize(("user", "tool", "expected"), [
    ("alice", "impact_report", (False, "impact of payments")),
    ("bob", "impact_report", (True, "licence_denied: revoked")),
    ("carol", "impact_report", (True, "licence_check_unavailable")),
    ("mallory", "impact_report", (True, "licence_check_unavailable")),
    (None, "impact_report", (True, "unauthenticated")),
    ("alice", "admin_export", (True, "not_authorized")),
])
async def test_protected_tools_over_the_mcp_protocol(user, tool, expected) -> None:
    RAN.clear()
    VERIFIED.clear()
    is_error, text = await call(user, tool, {"element": "payments"} if tool == "impact_report" else {})
    assert is_error == expected[0]
    assert expected[1] in text
    assert RAN == ([] if is_error else ["payments"]), "the tool body never runs unless allowed"
    assert VERIFIED == ([] if user in (None, "mallory") else [KEY(USERS[user])]), "no LicenChain call without a subject"


def test_configuration_fails_closed() -> None:
    with pytest.raises(LicenChainConfigError):
        protect_tool(client=None, resolve=resolve)  # type: ignore[arg-type]
    with pytest.raises(LicenChainConfigError):
        access_token_resolver(None)  # type: ignore[arg-type]
    assert anyio.run(access_token_resolver(lambda token: None)) is None, "no verified token means no subject"


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


class SyntheticVerifier:
    """Stand-in TokenVerifier: both tokens belong to the same principal (one session), with different licence claims."""

    async def verify_token(self, token: str):
        from mcp.server.auth.provider import AccessToken
        if token not in ("TOKEN-A", "TOKEN-B"):
            return None
        return AccessToken(token=token, client_id="synthetic-client", scopes=["tools"], subject="alice")


def test_http_uses_the_token_of_the_current_request_not_the_session_opener() -> None:
    from mcp.server.auth.settings import AuthSettings
    from mcp.server.transport_security import TransportSecuritySettings
    from starlette.testclient import TestClient

    lookup = {"TOKEN-A": 36, "TOKEN-B": 37}  # after rotation, the same user's new token maps to a revoked licence
    http_server = FastMCP(
        "synthetic-http", token_verifier=SyntheticVerifier(), json_response=True,
        auth=AuthSettings(issuer_url="https://auth.example", resource_server_url="http://testserver/mcp", required_scopes=["tools"],
                          validate_token_resource=False),
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False))

    @http_server.tool()
    @protect_tool(client=client, resolve=access_token_resolver(lambda token: LicenceSubject(
        KEY(lookup[token.token]), VerifyExpectation(MARKETPLACE, product_ref="example-architecture-tools"))))
    def whoami() -> str:
        return "allowed"

    def post(http, token: str, payload: dict, session: str | None = None):
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/json, text/event-stream",
                   "Content-Type": "application/json", **({"mcp-session-id": session} if session else {})}
        return http.post("/mcp", headers=headers, json=payload)

    with TestClient(http_server.streamable_http_app()) as http:
        opened = post(http, "TOKEN-A", {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "synthetic", "version": "1"}}})
        session = opened.headers["mcp-session-id"]
        post(http, "TOKEN-A", {"jsonrpc": "2.0", "method": "notifications/initialized"}, session)
        call = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "whoami", "arguments": {}}}
        first = post(http, "TOKEN-A", call, session).json()["result"]
        assert (first["isError"], first["content"][0]["text"]) == (False, "allowed")
        rotated = post(http, "TOKEN-B", {**call, "id": 3}, session).json()["result"]
        assert rotated["isError"] is True and "licence_denied: revoked" in rotated["content"][0]["text"]
