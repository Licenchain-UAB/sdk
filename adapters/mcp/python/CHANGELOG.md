# Changelog — licenchain-mcp (Python)

## 1.1.1

- Clarify standalone Python documentation and align coordinated package versions. No API or runtime behavior changes.

## 1.1.0

- Add reusable pre/post seller IAM hooks, trusted binding revalidation, pluggable verification and cache support for protected MCP tools.
- Require fresh, canonical commercial evidence before execution; support safe error policy and generic synthetic seller examples.

## 1.0.1

- Clarify the package description and align the coordinated SDK release version. No API or runtime behavior changes.

## 1.0.0

- First official stable release. Public API and behavior unchanged from the release candidate; package versions and dependency pins aligned.

## 0.1.0rc1 (release candidate)

- `protect_tool`: decorator for FastMCP tools (keeps the input schema); IAM subject, then LicenChain Verify, then your
  `authorize(licence, tool)` policy; failures are tool errors (`unauthenticated`, `licence_denied: <reason>`,
  `not_authorized`, `licence_check_unavailable`) and the tool body never runs.
- `access_token_resolver`: maps the access token verified by your MCP server to the licence in your records.
