"""Runs the shared Verify cache scenarios (tests/vectors/verify-cache.json) through the Python SDK (SIMULATED)."""
from __future__ import annotations

import threading
from datetime import datetime, timedelta

import pytest
from test_verify_vectors import BASE, KEY, Stub, expectation, load

from licenchain import CachedVerifier, LicenChainClient, LicenChainConfigError, VerifyExpectation

CACHE = load("verify-cache.json")


@pytest.mark.parametrize("scenario", CACHE["scenarios"], ids=[s["name"] for s in CACHE["scenarios"]])
def test_cache_scenario(scenario: dict) -> None:
    start = datetime.fromisoformat(CACHE["defaults"]["now"].replace("Z", "+00:00"))
    clock = {"now": start}
    state: dict = {"stub": None}

    def transport(request, timeout, max_bytes):
        assert state["stub"] is not None, "LicenChain must not be called for a cached step"
        return state["stub"](request, timeout, max_bytes)

    client = LicenChainClient(base_url=BASE, api_key=KEY, transport=transport, clock=lambda: clock["now"])
    options = CACHE["defaults"]["options"]
    cache = CachedVerifier(client, environment=options["environment"], positive_ttl_seconds=options["positiveTtlSeconds"],
                           negative_ttl_seconds=options["negativeTtlSeconds"], max_entries=options["maxEntries"],
                           clock=lambda: clock["now"])
    for step in scenario["steps"]:
        clock["now"] = start + timedelta(seconds=step["at"])
        stub = Stub(step["response"], None, CACHE["defaults"]["okBody"]) if "response" in step else None
        state["stub"] = stub
        call = step["call"]
        outcome = cache.verify_licence(call["licenceKey"], expectation(call["expect"]), tenant=call["tenant"])
        expected = step["expected"]
        assert (outcome.result.outcome, outcome.result.reason, outcome.from_cache) == (
            expected["outcome"], expected["reason"], expected["fromCache"]), f"step at +{step['at']}s"
        assert len(stub.calls) == 1 if stub else True


def test_cache_configuration_fails_closed() -> None:
    client = LicenChainClient(base_url=BASE, api_key=KEY)
    for bad in ({"environment": ""}, {"environment": "sandbox", "positive_ttl_seconds": 61},
                {"environment": "sandbox", "negative_ttl_seconds": 11}, {"environment": "sandbox", "max_entries": 0},
                {"environment": "sandbox", "positive_ttl_seconds": True}):
        with pytest.raises(LicenChainConfigError):
            CachedVerifier(client, **bad)
    with pytest.raises(LicenChainConfigError):
        CachedVerifier(client, environment="sandbox").verify_licence("k", VerifyExpectation("m", product_ref="p"), tenant="")


def test_clear_discards_a_check_already_in_flight() -> None:
    started, release, calls = threading.Event(), threading.Event(), []
    ok = Stub({"status": 200}, None, CACHE["defaults"]["okBody"])

    def transport(request, timeout, max_bytes):
        calls.append(1)
        if len(calls) == 1:
            started.set()
            release.wait(5)
        return ok(request, timeout, max_bytes)

    now = datetime.fromisoformat(CACHE["defaults"]["now"].replace("Z", "+00:00"))
    client = LicenChainClient(base_url=BASE, api_key=KEY, transport=transport, clock=lambda: now)
    cache = CachedVerifier(client, environment="sandbox", clock=lambda: now)
    body = CACHE["defaults"]["okBody"]
    args = (body["licenceKey"], VerifyExpectation(body["marketplaceId"], product_ref="example-workspace-pro"))
    worker = threading.Thread(target=cache.verify_licence, args=args, kwargs={"tenant": "tenant-a"})
    worker.start()
    started.wait(5)
    cache.clear()  # e.g. a revocation webhook arrived
    release.set()
    worker.join(5)
    assert cache.verify_licence(*args, tenant="tenant-a").from_cache is False, "the in-flight result was not cached"
    assert len(calls) == 2


def test_invalid_clock_bypasses_the_cache() -> None:
    from datetime import datetime as naive
    ok = Stub({"status": 200}, None, CACHE["defaults"]["okBody"])
    client = LicenChainClient(base_url=BASE, api_key=KEY, transport=ok)
    cache = CachedVerifier(client, environment="sandbox", clock=naive.now)  # naive: a common mistake
    body = CACHE["defaults"]["okBody"]
    result = cache.verify_licence(body["licenceKey"], VerifyExpectation(body["marketplaceId"], product_ref="example-workspace-pro"),
                                  tenant="tenant-a")
    assert result.from_cache is False
