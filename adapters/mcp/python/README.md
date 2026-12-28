# licenchain-mcp (Python)

MCP server middleware for `licenchain-sdk` and the official Python MCP SDK (FastMCP). Version `1.0.1`.

```python
@server.tool()
@protect_tool(client=client, resolve=access_token_resolver(licence_for_token), authorize=tool_policy)
async def impact_report(element: str) -> str: ...
```

`access_token_resolver` reads the token verified for the CURRENT HTTP request (not the one that opened a Streamable
HTTP session). Refusals are tool errors with codes; the tool body never runs. Customer runtimes are not assumed.
