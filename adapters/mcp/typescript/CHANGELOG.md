# Changelog — @licenchain/mcp

## 1.1.1

- Clarify standalone Python documentation and align coordinated package versions. No API or runtime behavior changes.

## 1.1.0

- Add reusable pre/post seller IAM hooks, trusted binding revalidation, pluggable verification and cache support for protected MCP tools.
- Require fresh, canonical commercial evidence before execution; support safe error policy and generic synthetic seller examples.

## 1.0.1

- Clarify the package description and align the coordinated SDK release version. No API or runtime behavior changes.

## 1.0.0

- First official stable release. Public API and behavior unchanged from the release candidate; package versions and dependency pins aligned.

## 0.1.0-rc.1 (release candidate)

- `protectTool`: wraps an official-MCP-SDK tool callback; IAM subject (`authInfo` of the current request), then
  LicenChain Verify, then your per-tool `authorize`; failures are `isError` results with short codes
  (`unauthenticated`, `licence_denied: <reason>`, `not_authorized`, `licence_check_unavailable`) and the tool body
  never runs. Structural types only: no runtime dependency on the MCP SDK.
- `authInfoResolver`: maps the request's verified `authInfo` to the licence in your records.
