# Changelog — licenchain-mcp (Python)

## 0.1.0rc1 (release candidate)

- `protect_tool`: decorator for FastMCP tools (keeps the input schema); IAM subject, then LicenChain Verify, then your
  `authorize(licence, tool)` policy; failures are tool errors (`unauthenticated`, `licence_denied: <reason>`,
  `not_authorized`, `licence_check_unavailable`) and the tool body never runs.
- `access_token_resolver`: maps the access token verified by your MCP server to the licence in your records.
