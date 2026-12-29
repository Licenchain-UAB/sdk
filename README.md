# LicenChain SDK & Access Adapters

**Integrate LicenChain licensing directly into your application with our TypeScript and Python SDKs.** Create licensing requests, track request status, securely process license issuance events and verify licenses. Ready-to-use adapters for Cloudflare Workers, Node.js, AWS Lambda and MCP simplify integration with your existing authentication and access control.

**Source version 1.1.0.** Install the latest published version from the Developer Portal. Both SDKs share the same public API contract. See the [Developer Portal](https://developers.licenchain.io/api/docs/sdk/) for integration guides and API reference.

## Layout

| Path | Package | Purpose |
| --- | --- | --- |
| `sdk/typescript/` | `@licenchain/sdk` (npm) | Full SDK functionality in TypeScript. No runtime dependencies. |
| `sdk/python/` | `licenchain-sdk` (PyPI, import `licenchain`) | Full SDK functionality in Python. Standard library only. |
| `adapters/cloudflare/` | `@licenchain/cloudflare` (npm) | All SDK operations in Cloudflare Workers and Pages. |
| `adapters/nodejs/` | `@licenchain/node` (npm) | All SDK operations in Node.js applications. |
| `adapters/aws-lambda/` | `@licenchain/aws-lambda` (npm), `licenchain-aws-lambda` (PyPI) | All SDK operations in AWS Lambda functions. |
| `adapters/mcp/` | `@licenchain/mcp` (npm), `licenchain-mcp` (PyPI) | License verification before MCP tool access; other licensing operations via the SDK. |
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

## Reusable verification and MCP access

Use the [verification policy and migration guide](docs/VERIFICATION.md) to configure stricter checks, durable
revision protection, bounded tenant-scoped caching and actual-outbound-attempt limits. The MCP adapter supports
seller authorization before and after the commercial check. The [runnable MCP examples](examples/README.md#protected-mcp-tools-and-reusable-verification)
exercise two synthetic sellers using the same SDK and adapters with different authorization callbacks.
