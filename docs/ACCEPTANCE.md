# SDK 1.0.0 integration acceptance

The SDK targets the public format-2 LicenChain Seller API contract pinned in `contract/openapi.json`.

| Evidence | Status |
| --- | --- |
| TypeScript and Python unit, contract-vector, transport and cache tests | Executed in CI against synthetic inputs and mocked API responses |
| Cloudflare, Node.js, AWS Lambda and MCP adapters | Local runtime/protocol tests; synthetic API responses |
| Production and Sandbox inbound API routes | Public contract and credential-free authentication responses checked |
| Licensing request creation and status | Verified against the Sandbox API in a reference integration |
| SDK package release pipeline | Python prerelease published, hashes and clean installation/import verified |
| End-to-end issuance, signed webhook, acknowledgement, and commercial access verification | Integration acceptance continues separately |

The SDKs do not replace seller authentication or access-control decisions. The first official stable release is owner-approved; integration acceptance remains a distinct customer deployment activity.
