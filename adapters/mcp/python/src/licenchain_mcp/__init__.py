"""MCP server middleware for ``licenchain-sdk``: licence-protected tools for the official Python MCP SDK (FastMCP).

Order of checks for every protected tool call: your IAM (the verified access token or session) identifies the caller,
your records supply the licence and expectation, LicenChain verifies the licence, and your ``authorize`` policy decides
per tool (roles, seats, tool permissions). Any failure becomes a tool error with a short code; the tool body never runs.
"""
from __future__ import annotations

import functools
import inspect
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, TypeVar, Union

import anyio
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser
from mcp.server.auth.provider import AccessToken
from mcp.server.fastmcp.exceptions import ToolError
from mcp.server.lowlevel.server import request_ctx

from licenchain import LicenChainClient, LicenChainConfigError, VerifiedLicence, VerifyExpectation

__all__ = ["LicenceSubject", "access_token_resolver", "current_access_token", "protect_tool"]

F = TypeVar("F", bound=Callable[..., Any])


@dataclass(frozen=True)
class LicenceSubject:
    """What your IAM resolved: the licence and the trusted expectation from YOUR records (never from tool arguments)."""
    licence_key: str
    expect: VerifyExpectation


Resolve = Callable[[], Union[LicenceSubject, None, Awaitable[Union[LicenceSubject, None]]]]
Authorize = Callable[[VerifiedLicence, str], Union[bool, Awaitable[bool]]]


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


async def _call(fn: Callable[..., Any], *args: Any) -> Any:
    """Async callables are awaited; sync ones (database lookups, policy services) run in a worker thread."""
    if inspect.iscoroutinefunction(fn):
        return await fn(*args)
    value = await anyio.to_thread.run_sync(fn, *args)
    return await value if inspect.isawaitable(value) else value


class _Refused(Exception):
    """The adapter's own refusal; anything else raised during the checks (including a ToolError from your hooks)
    becomes ``licence_check_unavailable`` so only codes ever reach the client."""


def protect_tool(*, client: LicenChainClient, resolve: Resolve, authorize: Authorize | None = None,
                 tool_name: str | None = None) -> Callable[[F], F]:
    """Decorate a tool function (below ``@server.tool()``). The tool runs only for an ``allowed`` licence AND when
    ``authorize(licence, tool_name)`` returns True. Errors: ``unauthenticated``, ``licence_denied: <reason>``,
    ``not_authorized``, ``licence_check_unavailable`` (also for any resolver or configuration error)."""
    if not isinstance(client, LicenChainClient) or not callable(resolve) or (authorize is not None and not callable(authorize)):
        raise LicenChainConfigError("protect_tool needs a LicenChainClient, resolve() and an optional authorize(licence, tool)")

    def decorate(fn: F) -> F:
        name = tool_name or fn.__name__

        @functools.wraps(fn)  # keeps the signature, so FastMCP still derives the tool's input schema
        async def wrapper(*args: Any, **kwargs: Any) -> Any:
            try:
                subject = await _call(resolve)
                if subject is None:
                    raise _Refused("unauthenticated")
                # The SDK client is synchronous (standard library): keep the event loop free.
                result = await anyio.to_thread.run_sync(client.verify_licence, subject.licence_key, subject.expect)
                if result.outcome == "denied":
                    raise _Refused(f"licence_denied: {result.reason}")
                if result.outcome != "allowed" or result.licence is None:
                    raise _Refused("licence_check_unavailable")
                if authorize is not None and await _call(authorize, result.licence, name) is not True:
                    raise _Refused("not_authorized")
            except _Refused as refused:
                raise ToolError(str(refused)) from None
            except Exception:  # noqa: BLE001 - IAM down, bad record or config: never run the tool, never details
                raise ToolError("licence_check_unavailable") from None
            value = fn(*args, **kwargs)
            return await value if inspect.isawaitable(value) else value

        return wrapper  # type: ignore[return-value]
    return decorate
