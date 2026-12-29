"""REAL FastMCP tool calls over official MCP protocol; all IAM and Verify responses SIMULATED."""
from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest
from mcp.server.fastmcp import FastMCP
from mcp.shared.memory import create_connected_server_and_client_session

from licenchain import (CachedVerifier, HttpResponse, LicenChainClient, RevisionProtection, SQLiteRevisionStore,
                       VerifyExpectation, VerifyResult)
from licenchain_mcp import LicenceSubject, protect_tool

KEY = "11155111:0x0c4022c08f664516cb7892b097763ddbb92ed1cf:36"
EXPECT = VerifyExpectation("synthetic-marketplace", product_ref="example-product")
SECRET = b"synthetic-example-reference-key-32bytes"


def response(*_, revision=3, withdrawn=False):
    return HttpResponse(200, {}, json.dumps({"schemaVersion": "1.0", "licenceKey": KEY, "issued": True,
        "valid": not withdrawn, "status": "revoked" if withdrawn else "active", "reason": None,
        "marketplaceId": EXPECT.marketplace_id, "assetId": "example-product", "productRef": EXPECT.product_ref,
        "buyerOrganizationId": None, "licenceHolderId": None, "transactionId": "synthetic-tx",
        "checkedAt": datetime.now(timezone.utc).isoformat(), "validFrom": "2026-01-01T00:00:00Z",
        "validUntil": "2099-01-01T00:00:00Z", "revision": revision}).encode())


def build_client(transport, guard):
    return LicenChainClient(base_url="https://sandbox.licenchain.example", api_key="synthetic-seller-api-key-0123456789",
                           transport=transport, revision_protection=guard)


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.mark.anyio
async def test_two_sellers_mcp_cache_pre_post_order_and_isolation(tmp_path):
    order = []
    state = {"seller": "A", "authorized": True, "binding": "principal-1", "mode": "normal", "calls": 0}
    db = tmp_path / "revision.db"
    guard = RevisionProtection("sandbox", SECRET, SQLiteRevisionStore(db))
    def transport(*args):
        order.append("verify"); state["calls"] += 1
        return response(*args)
    cache = CachedVerifier(build_client(transport, guard), environment="sandbox", credential_version="v1")
    server = FastMCP("two-synthetic-sellers")

    def resolve():
        order.append("resolve")
        return LicenceSubject(KEY, EXPECT, tenant=state["seller"], credential_version="v1", binding=state["binding"])

    def pre(subject, tool):
        order.append("pre")
        if subject.tenant == "A":  # policy A: grants by role
            return state["authorized"] and tool == "read_report"
        return state["authorized"] and subject.binding.startswith("principal")  # policy B: assignment-based

    def post(subject, licence, tool):
        order.append("post")
        if state["mode"] == "post-fail":
            return False
        if state["mode"] == "binding-change":
            state["binding"] = "principal-2"
        elif state["mode"] == "invalidate":
            cache.invalidate(KEY, tenant=subject.tenant)
        elif state["mode"] == "withdraw":
            other = build_client(lambda *_: response(revision=4, withdrawn=True), RevisionProtection("sandbox", SECRET, SQLiteRevisionStore(db)))
            assert other.verify_licence(KEY, EXPECT, tenant=subject.tenant).reason == "revoked"
        elif state["mode"] == "raise":
            raise RuntimeError(f"private identifier {KEY}")
        return state["authorized"]

    @server.tool()
    @protect_tool(verifier=cache, resolve=resolve, pre_authorize=pre, post_authorize=post)
    def read_report() -> str:
        order.append("execute")
        return "report"

    async with create_connected_server_and_client_session(server) as session:
        async def call(seller="A", *, mode="normal", authorization=True):
            state.update(seller=seller, mode=mode, authorized=authorization)
            order.clear()
            result = await session.call_tool("read_report", {})
            error = result.content[0].text
            assert KEY not in error
            return not result.isError
        assert not await call(authorization=False)
        assert order == ["resolve", "pre"] and state["calls"] == 0
        assert await call()
        assert order == ["resolve", "pre", "verify", "resolve", "post", "resolve", "execute"]
        assert await call()
        assert order == ["resolve", "pre", "resolve", "post", "resolve", "execute"] and state["calls"] == 1
        assert not await call(mode="post-fail") and "execute" not in order and state["calls"] == 1
        assert not await call(mode="binding-change") and "execute" not in order and state["calls"] == 1
        assert not await call(mode="raise") and "execute" not in order and state["calls"] == 1
        assert not await call(mode="invalidate") and "execute" not in order and state["calls"] == 1
        assert await call("B") and "verify" in order and state["calls"] == 2  # different seller, separate entry
        assert not await call("B", mode="withdraw") and "execute" not in order and state["calls"] == 2
        assert not await call("B") and "execute" not in order  # durable revocation, same old transport revision


@pytest.mark.anyio
@pytest.mark.parametrize("error_policy,expected", [('codes', 'licence_denied: not_valid'), ('generic', 'access_denied')])
async def test_custom_reason_cannot_escape_mcp_tool(error_policy, expected):
    called = []
    class CustomVerifier:
        def verify(self, *_args, **_kwargs):
            called.append("verify")
            return VerifyResult("denied", f"external secret {KEY}")
    app = FastMCP("synthetic-errors")

    @app.tool()
    @protect_tool(verifier=CustomVerifier(), resolve=lambda: LicenceSubject(KEY, EXPECT, tenant="a"),
                  pre_authorize=lambda *_: True, post_authorize=lambda *_: True, error_policy=error_policy)
    def forbidden() -> str:
        called.append("execute")
        return "should not run"

    async with create_connected_server_and_client_session(app) as session:
        result = await session.call_tool("forbidden", {})
        assert result.isError and expected in result.content[0].text and KEY not in result.content[0].text
        assert called == ["verify"]
