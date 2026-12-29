# AGENTS.md — licenchain-sdk

Rules for every contributor working in this SDK repository.

## Boundaries
- The SDKs are **server-side** clients of the published LicenChain Seller API. Never add a browser/frontend build, never
  put a Seller API key or webhook secret into a browser, an AI prompt, an MCP tool result or a consuming agent.
- The Seller's IAM, billing, gateway, seats and tool permissions decide access. SDKs and adapters only add the
  commercial licence check; they never replace or bypass Seller authorization.
- Adapters are thin: they call the SDK. No HTTP, crypto or contract parsing outside `sdk/typescript` and `sdk/python`.
- No customer data, real credentials, PII or proprietary application code. Synthetic fixtures only.
- Never invent operations. Use only `contract/openapi.json` (pinned, see `contract/PROVENANCE.json`) and the documented
  `licence.issued` event. A contract change starts with the published Seller API, then updates the pin, vectors and both SDKs.

## Verify-first
Before changing behaviour, read the pinned contract, the backend handler and the published guide. Report anything not
checked as INCONCLUSIVE. Label test evidence REAL (actual LicenChain environment or actual runtime), SIMULATED (stub
transport or fixture) or NOT TESTED / BLOCKED, and never present SIMULATED as live acceptance.

## Semantics that must hold in both languages
- Fail closed. Keep definitive business denial (`denied`) separate from technical failure (`unavailable`); both deny.
- Authorize only on HTTP 200, literal `valid === true`, `issued === true`, `status === "active"`, matching licence
  identity and trusted Seller expectations, fresh `checkedAt` and the current validity window.
- No redirects, bounded timeouts and response sizes, HTTPS base URLs only (loopback only when explicitly allowed for tests).
- Never log API keys, webhook secrets, signatures, licence keys or payloads; use fingerprints.
- Writes are idempotent: retry an unknown create outcome only with the same `Idempotency-Key` and body; never create a
  new order to recover.
- Webhooks: verify the raw-body HMAC and timestamp, validate the canonical v1.0 schema and authoritative evidence,
  correlate with the Seller's own records, and acknowledge (exact HTTP 200 + JSON ACK) only after durable acceptance.
- Shared vectors in `tests/vectors` are the parity contract; a behaviour change updates the vectors and both SDKs.

## Delivery
- Small PRs: at most 400 changed lines excluding lockfiles, generated files, vectors and snapshots. Reference the issue
  with a reference to the relevant public issue.
- Merge gate on the exact head SHA: required CI green, an independent review (different actor, fresh context) with verdict
  APPROVE and no blocking finding, then a squash merge pinned to that SHA. A push after review voids it.
- No package publishing (npm, PyPI), no public repository visibility change, no docs publication, no tag/release and no
  deployment without explicit owner approval. Release candidates require explicit prerelease approval; stable versions require completed acceptance, except the owner-approved first `1.0.0` release with a version-specific decision, all technical release gates, and separate customer integration acceptance. The owner also approved the metadata-only `1.0.1` patch, restricted to the exact independently reviewed source tree and both registry releases; this exception does not apply to future versions. The owner separately authorized stable 1.1.0 before the live customer integration regression on 29 December 2026: exact reviewed package source, all technical gates, verified current API contract and both registries are mandatory; customer acceptance stays tracked separately. The exception is restricted to that exact version. The owner separately approved 1.1.1 as a documentation-only patch, with package versions coordinated, independently reviewed exact source, prior stable receipts and all technical release gates preserved. No new customer acceptance is claimed.
- No changes to customer integrations.

- Treat the public SDK release as one product: review npm and PyPI summary/README, repository README, Developer Portal overview and install commands together. Use consistent sentence case and product vocabulary; explain all SDK operations in supported runtimes, distinguish runtime helpers from the full SDK, label TypeScript/npm and Python/PyPI links. Verify the live public surfaces before announcing a finished release.
