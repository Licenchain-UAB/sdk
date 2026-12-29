"""Shared policy, scope & revision parity vectors and SDK transport guard tests (SIMULATED transport)."""
from __future__ import annotations

import json
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor

import pytest
from test_verify_vectors import BASE, KEY, Stub, expectation, load

from licenchain import (FixedWindowRateLimiter, HttpResponse, InMemoryRevisionStore, LicenChainClient,
    LicenChainConfigError, RevisionProtection, SQLiteRevisionStore, TransportError, VerificationPolicy,
    licence_reference)

VECTORS = load("verify-policy-1043.json")
DEFAULTS = VECTORS["defaults"]
BODY = DEFAULTS["okBody"]
LICENCE = BODY["licenceKey"]
EXPECT = expectation(DEFAULTS["input"]["expect"])
NOW = datetime.fromisoformat(DEFAULTS["now"].replace("Z", "+00:00"))
SECRET = b"synthetic-example-reference-key-32bytes"
POLICY_NAMES = {"maxResponseAgeSeconds": "max_response_age_seconds", "maxFutureSkewSeconds": "max_future_skew_seconds",
                "requireValidityDates": "require_validity_dates", "strictJson": "strict_json",
                "requireExpectedIdentityFields": "require_expected_identity_fields"}


def client(transport, **kwargs):
    return LicenChainClient(base_url=BASE, api_key=KEY, transport=transport, clock=lambda: NOW, **kwargs)


@pytest.mark.parametrize("vector", VECTORS["cases"], ids=[c["name"] for c in VECTORS["cases"]])
def test_shared_policy_vectors(vector):
    data = {**DEFAULTS["input"], **vector.get("input", {})}
    stub = Stub(vector.get("response"), None, BODY)
    policy = VerificationPolicy(**{POLICY_NAMES[k]: v for k, v in vector["policy"].items()})
    outcome = client(stub, verification_policy=policy).verify_licence(data["licenceKey"], expectation(data["expect"]))
    assert outcome.outcome == vector["expected"]["outcome"]


@pytest.mark.parametrize("vector", VECTORS["referenceCases"])
def test_reference_vectors(vector):
    assert licence_reference(vector["licenceKey"], vector["secretUtf8"].encode(), environment=vector["environment"], tenant=vector["tenant"]) == vector["expected"]


@pytest.mark.parametrize("persistent", [False, True])
def test_revision_vectors(tmp_path, persistent):
    store = SQLiteRevisionStore(tmp_path / "revision.db") if persistent else InMemoryRevisionStore()
    ref = licence_reference(LICENCE, SECRET)
    for vector in VECTORS["revisionCases"]:
        if persistent:
            store = SQLiteRevisionStore(tmp_path / "revision.db")  # actual restart between each observation
        assert store.observe(ref, vector["revision"], vector["withdrawn"], vector["minimumRevision"]) is vector["accepted"]
    assert store.check(ref, 11) is False and store.check(ref, 12) is True
    assert store.observe(ref, 12, False, 14) is False
    assert store.observe(ref, 12, False) is False  # trusted minimum remains a durable floor
    assert store.observe(ref, 14, False) is True
    if persistent:
        assert LICENCE.encode() not in (tmp_path / "revision.db").read_bytes()


def test_atomic_sqlite_withdrawal_wins_same_revision(tmp_path):
    filename = tmp_path / "revision.db"
    ref = licence_reference(LICENCE, SECRET)
    SQLiteRevisionStore(filename)
    with ThreadPoolExecutor(max_workers=8) as pool:
        items = [pool.submit(SQLiteRevisionStore(filename).observe, ref, 11, i == 5) for i in range(16)]
        for item in items:
            item.result()
    assert SQLiteRevisionStore(filename).check(ref, 11) is False
    assert SQLiteRevisionStore(filename).observe(ref, 11, False) is False
    assert SQLiteRevisionStore(filename).observe(ref, 12, False) is True


def test_stale_foreign_or_invalid_denials_do_not_poison_revision(tmp_path):
    store = SQLiteRevisionStore(tmp_path / "rev.db")
    guard = RevisionProtection("sandbox", SECRET, store)
    good = client(Stub({}, None, BODY), revision_protection=guard)
    assert good.verify_licence(LICENCE, EXPECT, tenant="a").allowed
    for patch in ({"marketplaceId": "foreign"}, {"checkedAt": "2026-01-01T00:00:00Z"}, {"valid": True}, {"licenceKey": LICENCE[:-2]+"42"}):
        bad = client(Stub({"bodyPatch": {"revision": 99, "status": "revoked", "valid": False, **patch}}, None, BODY), revision_protection=guard)
        assert not bad.verify_licence(LICENCE, EXPECT, tenant="a").allowed
    assert good.verify_licence(LICENCE, EXPECT, tenant="a").allowed
    revoked = client(Stub({"bodyPatch": {"revision": 4, "status": "revoked", "valid": False, "validFrom": None, "validUntil": None}}, None, BODY),
                     verification_policy=VerificationPolicy(require_validity_dates=True), revision_protection=guard)
    assert not revoked.verify_licence(LICENCE, EXPECT, tenant="a").allowed
    assert good.verify_licence(LICENCE, EXPECT, tenant="a").reason == "revision_rejected"
    assert good.verify_licence(LICENCE, EXPECT, tenant="b").allowed
    assert client(Stub({}, None, BODY), revision_protection=RevisionProtection("production", SECRET, store)).verify_licence(LICENCE, EXPECT, tenant="a").allowed
    assert not client(Stub({"bodyPatch": {"revision": 4}}, None, BODY), revision_protection=RevisionProtection("sandbox", SECRET, SQLiteRevisionStore(tmp_path / "rev.db"))).verify_licence(LICENCE, EXPECT, tenant="a").allowed
    assert client(Stub({"bodyPatch": {"revision": 5}}, None, BODY), revision_protection=guard).verify_licence(LICENCE, EXPECT, tenant="a").allowed


def test_budget_only_counts_attempts_and_counts_transport_failures():
    t = [0.0]
    limiter = FixedWindowRateLimiter(2, 60, clock=lambda: t[0]); calls = []
    def transport(*_):
        calls.append(1)
        raise TransportError("synthetic technical error")
    bad = client(transport, rate_limiter=limiter)
    assert bad.verify_licence("invalid", EXPECT).reason == "invalid_licence_key"
    credential = LicenChainClient(base_url=BASE, api_key=lambda: "bad", transport=transport, rate_limiter=limiter)
    assert credential.verify_licence(LICENCE, EXPECT).reason == "credential_unavailable"
    assert bad.verify_licence(LICENCE, EXPECT).reason == "network_error"
    assert bad.verify_licence(LICENCE, EXPECT).reason == "network_error"
    assert bad.verify_licence(LICENCE, EXPECT).reason == "rate_limited"
    assert len(calls) == 2
    t[0] = 60.0
    assert bad.verify_licence(LICENCE, EXPECT).reason == "network_error"
    assert len(calls) == 3


def test_policy_cannot_weaken_bounds_or_configured_requirements():
    with pytest.raises(LicenChainConfigError):
        VerificationPolicy(max_response_age_seconds=121)
    with pytest.raises(LicenChainConfigError):
        VerificationPolicy(max_future_skew_seconds=61)
    with pytest.raises(LicenChainConfigError):
        licence_reference(LICENCE, SECRET, tenant="\ud800")
    strict = client(Stub({"bodyPatch": {"validFrom": None}}, None, BODY), verification_policy=VerificationPolicy(require_validity_dates=True))
    assert strict.verify_licence(LICENCE, EXPECT, policy=VerificationPolicy()).reason == "evidence_missing"
    stub = Stub({}, None, BODY)
    assert client(stub).verify_licence(LICENCE, EXPECT, policy=VerificationPolicy(require_expected_identity_fields=True)).reason == "evidence_missing"
    assert stub.calls == []
    def invalid_utf8(*_):
        return HttpResponse(200, {}, json.dumps(BODY).encode().replace(b"example-workspace-pro", b"\xff"))
    assert client(invalid_utf8).verify_licence(LICENCE, EXPECT, policy=VerificationPolicy(strict_json=True)).reason == "malformed_response"


def test_revision_store_failure_denies():
    class Broken:
        def observe(self, *_):
            raise RuntimeError("synthetic sensitive text")
        def check(self, *_):
            raise RuntimeError("synthetic sensitive text")
    result = client(Stub({}, None, BODY), revision_protection=RevisionProtection("sandbox", SECRET, Broken())).verify_licence(LICENCE, EXPECT, tenant="a")
    assert result.outcome == "unavailable" and result.reason == "revision_store_unavailable"
    assert "sensitive" not in repr(result)


def test_direct_client_final_check_bound_to_issued_receipt(tmp_path):
    from dataclasses import replace
    from licenchain import VerifyExpectation
    guard = RevisionProtection("sandbox", SECRET, SQLiteRevisionStore(tmp_path / "direct.db"))
    stub = Stub({}, None, BODY)
    original = client(stub, revision_protection=guard)
    policy = VerificationPolicy(max_response_age_seconds=60)
    result = original.verify(LICENCE, EXPECT, tenant="a", credential_version="v1", minimum_revision=2, policy=policy)
    assert result.allowed
    assert original.check_current(result, LICENCE, EXPECT, tenant="a", credential_version="v1", minimum_revision=2, policy=policy).allowed
    assert not original.check_current(result, LICENCE, EXPECT, tenant="b", credential_version="v1", minimum_revision=2, policy=policy).allowed
    assert not original.check_current(result, LICENCE, EXPECT, tenant="a", credential_version="v2", minimum_revision=2, policy=policy).allowed
    assert not original.check_current(result, LICENCE, EXPECT, tenant="a", credential_version="v1", minimum_revision=3, policy=policy).allowed
    assert not original.check_current(result, LICENCE, EXPECT, tenant="a", credential_version="v1", minimum_revision=2).allowed
    changed_expectation = VerifyExpectation(EXPECT.marketplace_id, product_ref=EXPECT.product_ref, asset_id=BODY["assetId"])
    assert not original.check_current(result, LICENCE, changed_expectation, tenant="a", credential_version="v1", minimum_revision=2, policy=policy).allowed
    assert not original.check_current(replace(result), LICENCE, EXPECT, tenant="a", credential_version="v1", minimum_revision=2, policy=policy).allowed
    assert not client(stub, revision_protection=guard).check_current(result, LICENCE, EXPECT, tenant="a", credential_version="v1", minimum_revision=2, policy=policy).allowed
    assert LICENCE not in repr(original._receipts)
    assert len(stub.calls) == 1
    object.__setattr__(result.licence, "revision", 99)
    assert not original.check_current(result, LICENCE, EXPECT, tenant="a", credential_version="v1", minimum_revision=2, policy=policy).allowed


def test_direct_client_checks_freshness_after_slow_revision_store():
    from datetime import timedelta
    now = [NOW]
    class BlockingStore(InMemoryRevisionStore):
        def check(self, *args):
            allowed = super().check(*args)
            now[0] += timedelta(seconds=121)  # simulate store blocking past evidence freshness without wall-clock delay
            return allowed
    direct = LicenChainClient(base_url=BASE, api_key=KEY, transport=Stub({}, None, BODY), clock=lambda: now[0],
                              revision_protection=RevisionProtection("sandbox", SECRET, BlockingStore()))
    assert direct.verify(LICENCE, EXPECT, tenant="a").reason == "stale_response"
