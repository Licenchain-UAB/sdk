# Release candidate acceptance

This release candidate targets the public format-2 LicenChain Seller API contract pinned in `contract/openapi.json`.

| Evidence | Status |
| --- | --- |
| TypeScript and Python unit, contract-vector, transport and cache tests | Executed in CI against synthetic inputs and mocked API responses |
| Cloudflare, Node.js, AWS Lambda and MCP adapters | Local runtime/protocol tests; synthetic API responses |
| Production and Sandbox inbound API routes | Public contract and credential-free authentication responses checked |
| Licensing request creation and status | Verified against the Sandbox API in a reference integration |
| End-to-end issuance, signed webhook, acknowledgement, and commercial access verification | Not yet fully verified in a live integration |
| Stable release | Pending complete integration acceptance |

The SDKs do not replace seller authentication or access-control decisions. A release candidate is intended for integration testing; it is not evidence that a customer deployment has passed end-to-end acceptance.
