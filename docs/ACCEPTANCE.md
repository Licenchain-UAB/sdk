# SDK 1.1.x integration acceptance

The SDK targets the same public format-2 Seller API contract pinned in `contract/openapi.json`. This is the coordinated source version; the Developer Portal and registries are authoritative for availability.

| Evidence | Status |
| --- | --- |
| TypeScript and Python unit, contract-vector, transport, revision and cache tests | Synthetic Seller HTTP and synthetic identities; reviewed source and CI required |
| Cloudflare, Node.js, AWS Lambda and MCP adapters | Local runtime/protocol checks with synthetic API responses |
| Protected MCP examples | Two independent synthetic seller authorization policies on actual local MCP protocol; tested cache, identity changes and withdrawal |
| Live Production and Sandbox contract and route evidence | Source-verified exact Production and Sandbox format-2 contract and all three unauthenticated route probes confirmed; repeat before publication |
| End-to-end reference integration: issuance, signed webhook, acknowledgement and commercial access | Pending real authorized Sandbox acceptance; local examples do not prove this |
| Package artifacts, registry publication and clean installs | Rehearsal and existing trusted publication gate; verify immutable public registry bytes and released-package examples before claiming the release |
| Developer Portal | Prepared draft; publish against the verified SDK release receipt and exact version |

The SDK and adapters never replace the seller's IAM or business access decisions. The owner explicitly approved the stable 1.1.0 release with the live customer regression tracked separately, and the 1.1.1 documentation-only patch with unchanged API/runtime behavior. See the exact-version decision and unchanged technical publication gates in [RELEASE.md](RELEASE.md).
