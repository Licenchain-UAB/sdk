// Decision tests with MCP-shaped `extra` objects (SIMULATED MCP runtime). LicenChain is a stub fetch (SIMULATED).
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { LicenChainConfigError } from '@licenchain/sdk';
import { client, KEY, MARKETPLACE, verified } from './fixtures.ts';
import { authInfoResolver, protectTool, type AuthInfoLike, type ToolErrorResult } from '../src/index.ts';

const TOKENS: Record<string, number> = { 'token-alice': 36, 'token-bob': 37, 'token-carol': 38 };
// Stand-in for the Seller's records: the verified token maps to a licence; the expectation is ours, not the caller's.
const resolve = authInfoResolver((auth: AuthInfoLike) => {
  if (auth.token === 'token-mallory') throw new Error('IAM down');
  const token = TOKENS[auth.token];
  return token ? { licenceKey: KEY(token), expect: { marketplaceId: MARKETPLACE, productRef: 'example-architecture-tools' } } : null;
});
const extra = (token?: string) => ({ authInfo: token ? { token, clientId: 'synthetic-client', scopes: ['tools'] } : undefined, requestId: 1 });

test('protected tool: allowed, denied, unavailable, IAM failure, anonymous and policy refusal', async () => {
  const ran: string[] = [];
  const report = protectTool({ client, toolName: 'impact_report', resolve, authorize: (_l, _t, e) => e.authInfo?.token !== 'token-alice-readonly' },
    async ({ element }: { element: string }, _extra: unknown) => { ran.push(element); return { content: [{ type: 'text' as const, text: `impact of ${element}` }] }; });
  const cases: [string | undefined, string | null][] = [
    ['token-alice', null], ['token-bob', 'licence_denied: revoked'], ['token-carol', 'licence_check_unavailable'],
    ['token-mallory', 'licence_check_unavailable'], [undefined, 'unauthenticated'],
  ];
  for (const [token, code] of cases) {
    verified.length = 0;
    ran.length = 0;
    const result = await report({ element: 'payments' }, extra(token));
    if (code === null) assert.deepEqual(result, { content: [{ type: 'text', text: 'impact of payments' }] });
    else assert.deepEqual(result, { content: [{ type: 'text', text: code }], isError: true });
    assert.deepEqual(ran, code === null ? ['payments'] : [], 'the tool body never runs unless allowed');
    assert.equal(verified.length, token && token !== 'token-mallory' ? 1 : 0, 'no LicenChain call without a subject');
  }
  const readonly = protectTool({ client, toolName: 'admin_export', resolve: () => ({ licenceKey: KEY(36), expect: { marketplaceId: MARKETPLACE, productRef: 'example-architecture-tools' } }), authorize: () => false },
    (_extra: unknown) => 'exported');
  assert.deepEqual(await readonly(extra('token-alice')), { content: [{ type: 'text', text: 'not_authorized' }], isError: true });
});

test('a tool keeps the policy it was created with', async () => {
  const resolve = () => ({ licenceKey: KEY(36), expect: { marketplaceId: MARKETPLACE, productRef: 'example-architecture-tools' } });
  const options = { client, toolName: 'impact_report', resolve, authorize: (_l: unknown, tool: string) => tool === 'impact_report' } as Parameters<typeof protectTool>[0];
  const tool = protectTool(options, (_extra: unknown) => 'ran');
  options.toolName = 'read_only'; // with options read per call, authorize would now refuse
  assert.equal(await tool({}), 'ran');
  const strictOptions = { client, toolName: 'admin_export', resolve, authorize: () => false } as Parameters<typeof protectTool>[0];
  const strict = protectTool(strictOptions, (_extra: unknown) => 'ran');
  strictOptions.authorize = () => true; // the object passed to protectTool itself
  assert.deepEqual(await strict({}), { content: [{ type: 'text', text: 'not_authorized' }], isError: true });
});

test('configuration fails closed', () => {
  assert.throws(() => protectTool({ client, toolName: '', resolve } as never, () => 1), LicenChainConfigError);
  assert.throws(() => protectTool({ client, toolName: 't' } as never, () => 1), LicenChainConfigError);
  assert.throws(() => authInfoResolver(null as never), LicenChainConfigError);
});

// Compile-time check (tsc in CI): the SDK's CallToolResult is an open object type (index signature); refusals must be
// assignable to it so `registerTool(name, config, protectTool(...))` type-checks without a cast.
type OpenCallToolResult = { [key: string]: unknown; content: { type: 'text'; text: string }[]; isError?: boolean };
export const refusalIsCallToolResult: (r: ToolErrorResult) => OpenCallToolResult = (r) => r;
