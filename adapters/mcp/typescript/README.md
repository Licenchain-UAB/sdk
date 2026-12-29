# @licenchain/mcp (TypeScript)

MCP server middleware for `@licenchain/sdk` and the official TypeScript MCP SDK. Structural types only: no runtime
dependency on the MCP SDK. Source version `1.1.1`.

```ts
server.registerTool('impact_report', { inputSchema }, protectTool({
  client, toolName: 'impact_report',
  resolve: authInfoResolver((authInfo) => licenceForToken(authInfo)), // the token verified for THIS request
  authorize: (licence, tool, extra) => toolAllowed(tool, extra),
}, async (args, extra) => ({ content: [{ type: 'text', text: await report(args) }] })));
```

Refusals are `isError` results with codes (`unauthenticated`, `licence_denied: <reason>`, `not_authorized`,
`licence_check_unavailable`); the tool body never runs.

For pre- and post-Verify seller authorization, pluggable verification and cache configuration, see the
[Developer Portal SDK & Integrations guides](https://developers.licenchain.io/api/docs/sdk/).
