# Security policy

- Report vulnerabilities privately to LicenChain (security contact provided at onboarding); do not open public issues.
- The SDKs never log or return credentials, webhook secrets, signatures, licence keys or payload bodies.
- Seller API keys and webhook secrets are injected server-side from environment variables or a secret manager. They
  must never reach a browser, an AI model/prompt, an MCP tool result or a consuming agent.
- Verification fails closed. A verifier outage never grants new access; positive cache entries never outlive
  `validUntil` or the configured TTL.
- Dependencies: the core SDKs have no third-party runtime dependencies. The Python MCP adapter depends on the official MCP SDK;
  optional runtime integrations declare their dependencies. JavaScript development dependencies are pinned through lockfiles and audited in CI.
