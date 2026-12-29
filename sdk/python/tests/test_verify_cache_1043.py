"""SDK cache and revocation tests with real SQLite and SIMULATED Verify transport."""
from __future__ import annotations

import threading
from dataclasses import replace
from datetime import timedelta

from test_verify_policy_1043 import BODY, EXPECT, LICENCE, NOW, SECRET, Stub, client
from licenchain import (CachedVerifier, FixedWindowRateLimiter, RevisionProtection, SQLiteRevisionStore,
                        VerificationPolicy, VerifyExpectation)


def test_cache_scope_guard_revocation_and_credential_rotation(tmp_path):
    filename = tmp_path / "revision.db"
    guard = RevisionProtection("sandbox", SECRET, SQLiteRevisionStore(filename))
    stub = Stub({}, None, BODY); version = ["v1"]
    primary = client(stub, revision_protection=guard, rate_limiter=FixedWindowRateLimiter(2, 60))
    cache = CachedVerifier(primary, environment="sandbox", clock=lambda: NOW, credential_version=lambda: version[0])
    result = cache.verify_licence(LICENCE, EXPECT, tenant="a")
    assert result.result.allowed and not result.from_cache
    assert cache.verify_licence(LICENCE, EXPECT, tenant="a").from_cache
    assert LICENCE not in repr(cache._entries)  # stored evidence is redacted
    assert cache.check_current(result.result, LICENCE, EXPECT, tenant="a").allowed
    # Separate process/store instance observes authoritative withdrawal. The warm cache must not authorize old data.
    withdrawing = client(Stub({"bodyPatch": {"revision": 4, "status": "revoked", "valid": False}}, None, BODY),
                         revision_protection=RevisionProtection("sandbox", SECRET, SQLiteRevisionStore(filename)))
    assert withdrawing.verify_licence(LICENCE, EXPECT, tenant="a").reason == "revoked"
    assert not cache.check_current(result.result, LICENCE, EXPECT, tenant="a").allowed
    assert cache.verify_licence(LICENCE, EXPECT, tenant="a").result.reason == "revision_rejected"
    version[0] = "v2"
    assert cache.check_current(result.result, LICENCE, EXPECT, tenant="a").reason == "invalidated"
    assert cache.verify_licence(LICENCE, EXPECT, tenant="a").result.reason == "revision_rejected"
    assert len(stub.calls) == 2  # cache hits did not consume budget
    assert cache.verify_licence(LICENCE, EXPECT, tenant="b").result.reason == "rate_limited"


def test_cache_current_fails_on_invalidation_and_revision_is_not_cached_by_policy():
    stub = Stub({}, None, BODY)
    cache = CachedVerifier(client(stub), environment="sandbox", clock=lambda: NOW)
    first = cache.verify(LICENCE, EXPECT, tenant="a")
    assert cache.check_current(first, LICENCE, EXPECT, tenant="a").allowed
    assert not cache.check_current(replace(first), LICENCE, EXPECT, tenant="a").allowed  # copy is not the observed receipt
    cache.invalidate(LICENCE, tenant="a")
    assert not cache.check_current(first, LICENCE, EXPECT, tenant="a").allowed
    assert cache.verify(LICENCE, EXPECT, tenant="a").allowed
    assert not cache.verify_licence(LICENCE, EXPECT, tenant="a", policy=VerificationPolicy(max_response_age_seconds=30)).from_cache
    assert cache.verify_licence(LICENCE, EXPECT, tenant="a", minimum_revision=4).result.reason == "revision_rejected"
    assert len(stub.calls) == 4


def test_inflight_clear_or_rotation_never_authorizes():
    for mode in ('clear', 'credential'):
        started, release = threading.Event(), threading.Event()
        version = ["v1"]; results = []
        def transport(*args):
            started.set(); release.wait(5)
            return Stub({}, None, BODY)(*args)
        cache = CachedVerifier(client(transport), environment="sandbox", clock=lambda: NOW, credential_version=lambda: version[0])
        worker = threading.Thread(target=lambda: results.append(cache.verify(LICENCE, EXPECT, tenant="A")))
        worker.start(); assert started.wait(5)
        if mode == 'clear': cache.clear()
        else: version[0] = "v2"
        release.set(); worker.join(5)
        assert len(results) == 1 and results[0].reason == "invalidated"


def test_default_cache_revocation_clears_distinct_expectation_warm_approval():
    relevant = [BODY]; calls = []
    def transport(*args):
        calls.append(1)
        return Stub({}, None, relevant[0])(*args)
    cache = CachedVerifier(client(transport), environment="sandbox", clock=lambda: NOW)
    other = VerifyExpectation(EXPECT.marketplace_id, product_ref=EXPECT.product_ref, asset_id=BODY["assetId"])
    assert cache.verify(LICENCE, EXPECT, tenant="a").allowed
    relevant[0] = {**BODY, "status": "revoked", "valid": False, "revision": 4}
    assert cache.verify(LICENCE, other, tenant="a").reason == "revoked"
    assert cache.verify_licence(LICENCE, EXPECT, tenant="a").result.reason == "revoked"
    assert len(calls) == 3


def test_strict_freshness_limits_positive_and_negative_cache():
    now = [NOW]
    stub = Stub({}, None, BODY)
    cache = CachedVerifier(client(stub), environment="sandbox", clock=lambda: now[0],
                           verification_policy=VerificationPolicy(max_response_age_seconds=2))
    assert cache.verify(LICENCE, EXPECT, tenant="a").allowed
    now[0] += timedelta(seconds=2)
    assert cache.verify_licence(LICENCE, EXPECT, tenant="a").result.reason == "stale_response"


def test_explicit_credential_epoch_new_request_invalidates_inflight_old_request():
    started, release = threading.Event(), threading.Event(); results = []; calls = []
    def transport(*args):
        calls.append(1)
        if len(calls) == 1:
            started.set(); release.wait(5)
        return Stub({}, None, BODY)(*args)
    cache = CachedVerifier(client(transport), environment="sandbox", clock=lambda: NOW)
    worker = threading.Thread(target=lambda: results.append(cache.verify(LICENCE, EXPECT, tenant="a", credential_version="v1")))
    worker.start(); assert started.wait(5)
    current = cache.verify(LICENCE, EXPECT, tenant="a", credential_version="v2")
    release.set(); worker.join(5)
    assert current.allowed and len(results) == 1 and results[0].reason == "invalidated"
    assert cache.check_current(current, LICENCE, EXPECT, tenant="a", credential_version="v2").allowed


def test_delayed_older_credential_provider_cannot_restore_previous_epoch():
    first_read, release = threading.Event(), threading.Event(); results = []; reads = []
    def version():
        reads.append(1)
        if len(reads) == 1:
            first_read.set(); release.wait(5)
            return "v1"
        return "v2"
    stub = Stub({}, None, BODY)
    cache = CachedVerifier(client(stub), environment="sandbox", clock=lambda: NOW, credential_version=version)
    worker = threading.Thread(target=lambda: results.append(cache.verify(LICENCE, EXPECT, tenant="a")))
    worker.start(); assert first_read.wait(5)
    fresh = cache.verify(LICENCE, EXPECT, tenant="a")
    release.set(); worker.join(5)
    assert fresh.allowed and len(results) == 1 and results[0].reason == "invalidated" and len(stub.calls) == 1
    assert cache.check_current(fresh, LICENCE, EXPECT, tenant="a").allowed


def test_custom_allowed_verifier_extras_not_retained_in_cache():
    from dataclasses import dataclass, fields
    from licenchain import VerifiedLicence, VerifyResult
    class CustomVerifier:
        def verify(self, *args, **kwargs):
            original = client(Stub({}, None, BODY)).verify_licence(LICENCE, EXPECT).licence
            @dataclass(frozen=True)
            class Extra(VerifiedLicence):
                custom_extra: str = LICENCE
            with_extra = Extra(**{f.name: getattr(original, f.name) for f in fields(VerifiedLicence)})
            return VerifyResult("allowed", "active", field=LICENCE, licence=with_extra)
    cache = CachedVerifier(CustomVerifier(), environment="sandbox", clock=lambda: NOW)
    result = cache.verify(LICENCE, EXPECT, tenant="a")
    assert result.allowed and result.field is None and not hasattr(result.licence,"custom_extra")
    assert LICENCE not in repr(cache._entries)


def test_custom_expectation_extras_not_retained_or_passed_to_verifier():
    from dataclasses import dataclass
    from licenchain import VerifyExpectation

    @dataclass(frozen=True)
    class SellerExpectation(VerifyExpectation):
        sensitive_extra: str = LICENCE

    class SensitiveString(str):
        def __repr__(self):
            return LICENCE  # even a known field's subclass must not carry arbitrary representation

    extended = SellerExpectation(SensitiveString(EXPECT.marketplace_id), product_ref=EXPECT.product_ref)
    calls = []
    class CustomVerifier:
        def verify(self, licence_key, expect, **kwargs):
            calls.append(1)
            assert type(expect) is VerifyExpectation and type(expect.marketplace_id) is str
            return client(Stub({}, None, BODY)).verify_licence(licence_key, expect)

    cache = CachedVerifier(CustomVerifier(), environment="sandbox", clock=lambda: NOW)
    actual = cache.verify(LICENCE, extended, tenant="a")
    assert actual.allowed and cache.check_current(actual, LICENCE, extended, tenant="a").allowed
    assert cache.verify_licence(LICENCE, EXPECT, tenant="a").from_cache  # same documented binding
    assert calls == [1]
    assert LICENCE not in repr(cache._entries) and LICENCE not in repr(cache._receipts)
