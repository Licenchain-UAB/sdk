"""MCP server middleware for ``licenchain-sdk``: licence-protected tools for the official Python MCP SDK (FastMCP).

Order: trusted seller binding, optional pre-Verify seller IAM, licence verification, fresh binding and seller IAM
revalidation, final non-transport commercial check where supported, then execution. The seller owns IAM.
The legacy client and authorize API remains supported. All failures block the tool.
"""
from __future__ import annotations

import functools
import inspect
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from typing import Any, TypeVar, Union

import anyio
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser
from mcp.server.auth.provider import AccessToken
from mcp.server.fastmcp.exceptions import ToolError
from mcp.server.lowlevel.server import request_ctx

from licenchain import (LicenceVerifier, LicenChainClient, LicenChainConfigError, VerifiedLicence, VerificationPolicy,
                       VerifyExpectation, VerifyResult, revalidate_licence)

__all__ = ["LicenceSubject", "access_token_resolver", "current_access_token", "protect_tool"]

F = TypeVar("F", bound=Callable[..., Any])


@dataclass(frozen=True)
class LicenceSubject:
    """What your IAM resolved: the licence and the trusted expectation from YOUR records (never from tool arguments)."""
    licence_key: str = field(repr=False)
    expect: VerifyExpectation
    tenant: str | None = None
    credential_version: str | None = None
    minimum_revision: int | None = None
    policy: VerificationPolicy | None = None
    binding: str | None = field(default=None, repr=False)  # seller-owned non-secret principal/grant version


Resolve = Callable[[], Union[LicenceSubject, None, Awaitable[Union[LicenceSubject, None]]]]
Authorize = Callable[[VerifiedLicence, str], Union[bool, Awaitable[bool]]]
PreAuthorize = Callable[[LicenceSubject, str], Union[bool, Awaitable[bool]]]
PostAuthorize = Callable[[LicenceSubject, VerifiedLicence, str], Union[bool, Awaitable[bool]]]


def current_access_token() -> AccessToken | None:
    """The token your ``TokenVerifier`` verified for the CURRENT HTTP request. (``get_access_token()`` can return the
    token that opened a stateful Streamable HTTP session instead, which may since have been rotated or re-scoped.)"""
    try:
        request = getattr(request_ctx.get(), "request", None)
    except LookupError:
        return None
    user = getattr(request, "scope", {}).get("user") if request is not None else None
    return user.access_token if isinstance(user, AuthenticatedUser) else None


def access_token_resolver(lookup: Callable[[AccessToken], LicenceSubject | None | Awaitable[LicenceSubject | None]]) -> Resolve:
    """A ``resolve`` reading the access token verified for the current HTTP request; ``lookup`` maps it to the licence
    in your records (sync lookups run in a worker thread). No token means no subject."""
    if not callable(lookup):
        raise LicenChainConfigError("lookup(access_token) must be callable")

    async def resolve() -> LicenceSubject | None:
        token = current_access_token()
        return await _call(lookup, token) if token is not None else None
    return resolve


async def _call(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """Async callables are awaited; sync ones (database lookups, policy services) run in a worker thread."""
    if inspect.iscoroutinefunction(fn):
        return await fn(*args, **kwargs)
    value = await anyio.to_thread.run_sync(functools.partial(fn, *args, **kwargs))
    return await value if inspect.isawaitable(value) else value


class _Refused(Exception):
    """The adapter's own refusal; anything else raised during the checks (including a ToolError from your hooks)
    becomes ``licence_check_unavailable`` so only codes ever reach the client."""


# Only documented SDK reasons may appear in tool errors. Never stringify arbitrary custom verifier reasons.
_DENIAL_REASONS = frozenset({"invalid_licence_key", "licence_not_found", "not_issued", "not_valid", "status_unknown",
    "suspended", "revoked", "expired", "not_yet_valid", "unverified", "marketplace_mismatch", "product_mismatch",
    "asset_mismatch", "buyer_organization_mismatch", "licence_holder_mismatch", "evidence_missing", "revision_rejected"})


def _snapshot(value: LicenceSubject | None) -> LicenceSubject | None:
    if value is None:
        return None
    if not isinstance(value, LicenceSubject) or not isinstance(value.expect, VerifyExpectation) or             (value.policy is not None and not isinstance(value.policy, VerificationPolicy)):
        raise LicenChainConfigError("resolve must supply a trusted LicenceSubject")
    if not isinstance(value.licence_key, str) or any(v is not None and (not isinstance(v, str) or not v) for v in (value.tenant, value.credential_version, value.binding)):
        raise LicenChainConfigError("invalid trusted licence binding")
    if value.minimum_revision is not None and (type(value.minimum_revision) is not int or not 1 <= value.minimum_revision <= 2**53-1):
        raise LicenChainConfigError("invalid trusted minimum revision")
    return replace(value, expect=replace(value.expect), policy=replace(value.policy) if value.policy is not None else None)


def _require_allowed(result: VerifyResult) -> VerifiedLicence:
    if not isinstance(result, VerifyResult):
        raise _Refused("licence_check_unavailable")
    if result.outcome == "denied":
        reason = result.reason if isinstance(result.reason, str) and result.reason in _DENIAL_REASONS else "not_valid"
        raise _Refused(f"licence_denied: {reason}")
    if result.outcome != "allowed" or result.reason != "active" or not isinstance(result.licence, VerifiedLicence):
        raise _Refused("licence_check_unavailable")
    return result.licence


def protect_tool(*, client: LicenChainClient | None = None, verifier: LicenceVerifier | None = None, resolve: Resolve,
                 authorize: Authorize | None = None, pre_authorize: PreAuthorize | None = None,
                 post_authorize: PostAuthorize | None = None, error_policy: str = "codes",
                 tool_name: str | None = None) -> Callable[[F], F]:
    """Protect any FastMCP tool. Use either the legacy client or a normalized verifier (e.g. CachedVerifier).

    To enforce permission before and after the commercial check, supply pre_authorize and post_authorize. A pre-only
    callback is re-run after Verify. Legacy authorize(licence, tool) remains an additional post gate. Every enhanced
    call re-resolves the trusted binding and compares it before executing. A cache hit still performs both IAM checks.
    `error_policy='generic'` exposes only access_denied; `codes` exposes documented sanitized refusal codes.
    """
    if (client is None) == (verifier is None) or (client is not None and not callable(getattr(client, "verify_licence", None))) or             (verifier is not None and not callable(getattr(verifier, "verify", None))) or not callable(resolve) or             any(hook is not None and not callable(hook) for hook in (authorize, pre_authorize, post_authorize)) or error_policy not in ("codes", "generic"):
        raise LicenChainConfigError("protect_tool requires exactly one verifier/client, resolve, optional IAM callbacks and a supported error_policy")

    def decorate(fn: F) -> F:
        name = tool_name or fn.__name__

        @functools.wraps(fn)
        async def wrapper(*args: Any, **kwargs: Any) -> Any:
            try:
                subject = _snapshot(await _call(resolve))
                if subject is None:
                    raise _Refused("unauthenticated")
                enhanced = (verifier is not None or pre_authorize is not None or post_authorize is not None or
                            any(item is not None for item in (subject.tenant, subject.policy, subject.credential_version, subject.minimum_revision, subject.binding)))
                if pre_authorize is not None and await _call(pre_authorize, _snapshot(subject), name) is not True:
                    raise _Refused("not_authorized")
                options = {"tenant": subject.tenant, "credential_version": subject.credential_version,
                           "minimum_revision": subject.minimum_revision, "policy": replace(subject.policy) if subject.policy is not None else None}
                active = verifier if verifier is not None else client
                assert active is not None
                if enhanced:
                    method = getattr(active, "verify", None)
                    if not callable(method):
                        raise _Refused("licence_check_unavailable")
                    result = await _call(method, subject.licence_key, replace(subject.expect), **options)
                else:
                    # Exact legacy signature (custom existing clients need not implement the new protocol).
                    result = await _call(client.verify_licence, subject.licence_key, subject.expect)
                licence = _require_allowed(result)
                if enhanced:
                    # Validate the returned evidence's identity/shape before handing it to IAM callbacks, without
                    # retaining any seller-defined result/subclass fields. Actual current-time/store checks follow.
                    accepted = revalidate_licence(result, subject.licence_key, subject.expect, licence.checked_at,
                        **({"policy": subject.policy} if subject.policy is not None else {}), minimum_revision=subject.minimum_revision or 1)
                    licence = _require_allowed(accepted)
                if enhanced and _snapshot(await _call(resolve)) != subject:
                    raise _Refused("not_authorized")
                if post_authorize is not None:
                    if await _call(post_authorize, _snapshot(subject), replace(licence), name) is not True:
                        raise _Refused("not_authorized")
                elif pre_authorize is not None and await _call(pre_authorize, _snapshot(subject), name) is not True:
                    raise _Refused("not_authorized")
                if authorize is not None and await _call(authorize, replace(licence), name) is not True:
                    raise _Refused("not_authorized")
                if enhanced:
                    if _snapshot(await _call(resolve)) != subject:
                        raise _Refused("not_authorized")
                    check = getattr(active, "check_current", None)
                    if callable(check):
                        final = await _call(check, result, subject.licence_key, replace(subject.expect), **options)
                    else:
                        # Seller-supplied verifier owns raw-policy and revision guarantees. Still recheck the returned
                        # licence identity, declared policy, freshness and validity locally without a second transport.
                        final = revalidate_licence(result, subject.licence_key, subject.expect, datetime.now(timezone.utc),
                            **({"policy": subject.policy} if subject.policy is not None else {}), minimum_revision=subject.minimum_revision or 1)
                    final_evidence = _require_allowed(final)
                    if final_evidence != licence:
                        raise _Refused("licence_check_unavailable")
            except _Refused as refused:
                raise ToolError("access_denied" if error_policy == "generic" else str(refused)) from None
            except Exception:  # IAM, config or technical failure: never send details or run the body
                raise ToolError("access_denied" if error_policy == "generic" else "licence_check_unavailable") from None
            value = fn(*args, **kwargs)
            return await value if inspect.isawaitable(value) else value

        return wrapper  # type: ignore[return-value]
    return decorate
