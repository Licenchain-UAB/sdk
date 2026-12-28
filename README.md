# LicenChain SDK & Access Adapters

Server-side SDKs and thin access adapters for the LicenChain Seller API: licence **Verify**, **licensing request**
creation and **Request Status**, and signed **`licence.issued` webhook** verification with correlated acknowledgements.
See the [Developer Portal](https://developers.licenchain.io/api/docs/sdk/) for integration guides and API reference.

> **Release candidate: `0.1.0-rc.1` (npm) / `0.1.0rc1` (PyPI).** This is a prerelease for integration testing, not a stable release. See [acceptance status](docs/ACCEPTANCE.md) and [the pinned API contract](contract/PROVENANCE.json).

## Layout

| Path | Package | Purpose |
| --- | --- | --- |
| `sdk/typescript/` | `@licenchain/sdk` (npm) | Portable fetch-based client (Node.js, Cloudflare Workers, Lambda). No runtime dependencies. |
| `sdk/python/` | `licenchain-sdk` (PyPI, import `licenchain`) | Standard-library client with the same semantics. |
| `adapters/cloudflare/` | `@licenchain/cloudflare` | Workers / Pages Functions: protected content/API, commerce request/status and webhook receiver. |
| `adapters/nodejs/` | `@licenchain/node` | Framework-neutral Node.js middleware and webhook handler. |
| `adapters/aws-lambda/` | `@licenchain/aws-lambda`, `licenchain-aws-lambda` | Lambda handlers (TypeScript, Python), FastAPI dependency, secret providers. |
| `adapters/mcp/` | `@licenchain/mcp`, `licenchain-mcp` | MCP server middleware for protected tools (TypeScript, Python). |
| `examples/` | – | Minimal runnable examples (allowed, denied, unavailable) against a local synthetic stub. |
| `tests/vectors/` | – | Language-neutral contract vectors run by both SDKs. |
| `contract/` | – | Pinned OpenAPI contract, provenance and drift check. |

## Responsibility boundary

The Seller's own IAM, billing, gateway and seat/tool policy authenticate the caller and decide access. The SDK adds
one input to that decision: whether the **correct organization's** commercial licence is currently valid in
LicenChain. Protected work proceeds only when **both** are true. Credentials stay server-side; verification fails
closed, and the SDK reports a definitive denial (`denied`) separately from an unavailable verifier (`unavailable`).

## Licence

The SDKs, adapters and reusable examples are licensed under the [MIT License](LICENSE). LicenChain's hosted
platform and commercial services are separate from this code licence. See `SECURITY.md` and `AGENTS.md` for security reporting and contribution rules.
