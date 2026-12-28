/**
 * MCP server middleware for `@licenchain/sdk`: licence-protected tools for the official TypeScript MCP SDK
 * (`McpServer.registerTool` / `tool` callbacks). Structural types only, so it works with any SDK version that passes a
 * `RequestHandlerExtra` as the callback's last argument; no runtime dependency on the MCP SDK.
 *
 * Every call: your IAM (the `authInfo` your transport verified for THIS request) identifies the caller, your records
 * supply the licence and expectation, LicenChain verifies, and your `authorize` policy decides per tool. Failures are
 * tool results with `isError: true` and a short code; the tool body never runs.
 */
import { LicenChainConfigError, type LicenChainClient, type VerifiedLicence, type VerifyExpectation } from '@licenchain/sdk';

/** The `authInfo` the MCP SDK attaches to a request after your bearer-token verification (structural). */
export interface AuthInfoLike { token: string; clientId: string; scopes: string[]; expiresAt?: number; extra?: Record<string, unknown> }
/** The handler's last argument (`RequestHandlerExtra` in the MCP SDK), structurally. */
export interface ToolExtraLike { authInfo?: AuthInfoLike; signal?: AbortSignal; [key: string]: unknown }
// A type alias (not an interface) so it is assignable to the SDK's open `CallToolResult` type.
export type ToolErrorResult = { content: { type: 'text'; text: string }[]; isError: true };

/** What your IAM resolved: the licence and the trusted expectation from YOUR records (never from tool arguments). */
export interface LicenceSubject { licenceKey: string; expect: VerifyExpectation }

export interface ProtectToolOptions {
  client: LicenChainClient;
  toolName: string;
  resolve: (extra: ToolExtraLike) => Promise<LicenceSubject | null> | LicenceSubject | null;
  /** Your per-tool policy (roles, seats, tool permissions). Only `true` lets the tool run. */
  authorize?: (licence: VerifiedLicence, toolName: string, extra: ToolExtraLike) => Promise<boolean> | boolean;
}

/** A `resolve` mapping the request's verified `authInfo` (per HTTP request in the MCP SDK) to the licence in your records. */
export function authInfoResolver(lookup: (authInfo: AuthInfoLike) => Promise<LicenceSubject | null> | LicenceSubject | null): ProtectToolOptions['resolve'] {
  if (typeof lookup !== 'function') throw new LicenChainConfigError('lookup(authInfo) must be a function');
  return (extra) => (extra?.authInfo && typeof extra.authInfo.token === 'string' ? lookup(extra.authInfo) : null);
}

const refusal = (code: string): ToolErrorResult => ({ content: [{ type: 'text', text: code }], isError: true });

/**
 * Wraps a tool callback (`(args, extra)` or `(extra)`); the extra is its last argument. The callback runs only for an
 * `allowed` licence that `authorize` accepts; otherwise the result is an error with `unauthenticated`,
 * `licence_denied: <reason>`, `not_authorized` or `licence_check_unavailable` (also for any resolver/config error).
 */
export function protectTool<Args extends unknown[], R>(
  options: ProtectToolOptions,
  handler: (...args: Args) => R | Promise<R>,
): (...args: Args) => Promise<R | ToolErrorResult> {
  if (typeof options?.client?.verifyLicence !== 'function' || typeof options.resolve !== 'function' || typeof options.toolName !== 'string'
    || !options.toolName || (options.authorize !== undefined && typeof options.authorize !== 'function') || typeof handler !== 'function') {
    throw new LicenChainConfigError('protectTool needs client, toolName, resolve(extra), an optional authorize and the tool callback');
  }
  // Copied now: later changes to the options object cannot alter this tool's policy.
  const { client, toolName, resolve, authorize } = options;
  return async (...args) => {
    const last = args[args.length - 1];
    const extra: ToolExtraLike = typeof last === 'object' && last !== null ? last as ToolExtraLike : {};
    try {
      const subject = await resolve(extra);
      if (!subject) return refusal('unauthenticated');
      const result = await client.verifyLicence({ licenceKey: subject.licenceKey, expect: subject.expect, ...(extra.signal ? { signal: extra.signal } : {}) });
      if (result.outcome === 'denied') return refusal(`licence_denied: ${result.reason}`);
      if (result.outcome !== 'allowed') return refusal('licence_check_unavailable');
      if (authorize && (await authorize(result.licence, toolName, extra)) !== true) return refusal('not_authorized');
    } catch {
      return refusal('licence_check_unavailable'); // IAM down, bad record or config: never run the tool, never details
    }
    return handler(...args);
  };
}
