// REAL MCP protocol test with the official TypeScript SDK (McpServer + Client over the SDK's in-memory transport).
// Runs wherever `@modelcontextprotocol/sdk` is installed (CI installs it as a devDependency); skipped otherwise and
// reported as NOT TESTED in that environment. LicenChain is a stub fetch (SIMULATED).
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { protectTool, type LicenceSubject } from '../src/index.ts';
import { client, KEY, MARKETPLACE } from './fixtures.ts';

async function load() {
  try {
    const root = '@modelcontextprotocol/sdk'; // non-literal specifiers: type-checking never needs the SDK installed
    const [{ McpServer }, { Client }, { InMemoryTransport }] = await Promise.all([
      import(`${root}/server/mcp.js`), import(`${root}/client/index.js`), import(`${root}/inMemory.js`),
    ]);
    return { McpServer, Client, InMemoryTransport };
  } catch {
    return null;
  }
}

const sdk = await load();

test('protected tools over the real MCP protocol', { skip: sdk ? false : '@modelcontextprotocol/sdk not installed here (NOT TESTED)' }, async () => {
  const { McpServer, Client, InMemoryTransport } = sdk!;
  let caller: number | null = 36; // stand-in for the transport-verified identity of the current request
  const ran: string[] = [];
  const resolve = (): LicenceSubject | null => (caller === null ? null : { licenceKey: KEY(caller), expect: { marketplaceId: MARKETPLACE, productRef: 'example-architecture-tools' } });
  const server = new McpServer({ name: 'synthetic-architecture-tools', version: '0.0.0' });
  server.registerTool('whoami', { description: 'Synthetic protected tool' },
    protectTool({ client, toolName: 'whoami', resolve }, (_extra: unknown) => { ran.push('whoami'); return { content: [{ type: 'text' as const, text: 'allowed' }] }; }));
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await server.connect(serverTransport);
  const mcp = new Client({ name: 'synthetic-client', version: '0.0.0' });
  await mcp.connect(clientTransport);
  try {
    const text = (result: { content: unknown }) => (result.content as { text: string }[])[0]!.text;
    const ok = await mcp.callTool({ name: 'whoami', arguments: {} });
    assert.deepEqual([ok.isError ?? false, text(ok)], [false, 'allowed']);
    caller = 37;
    const denied = await mcp.callTool({ name: 'whoami', arguments: {} });
    assert.deepEqual([denied.isError, text(denied)], [true, 'licence_denied: revoked']);
    caller = null;
    const anonymous = await mcp.callTool({ name: 'whoami', arguments: {} });
    assert.deepEqual([anonymous.isError, text(anonymous)], [true, 'unauthenticated']);
    assert.deepEqual(ran, ['whoami'], 'the tool body ran only for the allowed call');
  } finally {
    await mcp.close();
    await server.close();
  }
});
