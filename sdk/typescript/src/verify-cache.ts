import { LicenChainConfigError } from './config.ts';
import type { LicenChainClient } from './index.ts';
import { parseLicenceKey } from './licence-key.ts';
import type { VerifyExpectation, VerifyRequest, VerifyResult } from './verify.ts';

export const MAX_POSITIVE_TTL_SECONDS = 60;
export const MAX_NEGATIVE_TTL_SECONDS = 10;

export interface VerifyCacheOptions {
  /** Trusted environment label (e.g. `sandbox`); part of every key so environments never share entries. */
  environment: string;
  /** How long an `allowed` result may be reused (1-60 s, default 30); never beyond the licence's `validUntil`. */
  positiveTtlSeconds?: number;
  /** How long a business denial may be reused (0-10 s, default 5). `unavailable` results are never cached. */
  negativeTtlSeconds?: number;
  /** Bounded size (1-100000, default 1000); the least recently used entry is evicted first. */
  maxEntries?: number;
  now?: () => Date;
}

/** A Verify request scoped to YOUR tenant (organisation/workspace) so entries are never shared across tenants. */
export interface CachedVerifyRequest extends VerifyRequest { tenant: string }
export type CachedVerifyResult = VerifyResult & { fromCache: boolean };

export interface CachedVerifier {
  verifyLicence(request: CachedVerifyRequest): Promise<CachedVerifyResult>;
  /** Drop every entry (e.g. after a revocation webhook or a configuration change). */
  clear(): void;
}

const inRange = (value: number, min: number, max: number) => Number.isFinite(value) && value >= min && value <= max;

function keyOf(environment: string, request: CachedVerifyRequest): string {
  const expect: VerifyExpectation = request.expect;
  return JSON.stringify([
    environment, request.tenant, parseLicenceKey(request.licenceKey)?.key ?? request.licenceKey,
    expect.marketplaceId, expect.productRef ?? null, expect.assetId ?? null, expect.buyerOrganizationId ?? null, expect.licenceHolderId ?? null,
  ]);
}

/**
 * Opt-in, bounded result cache in front of `client.verifyLicence`. It caches licence verdicts only (never your IAM
 * decision): `allowed` for at most `positiveTtlSeconds` counted from LicenChain's `checkedAt` and never past
 * `validUntil`, business denials for at most `negativeTtlSeconds`, and never `unavailable`. Keys are scoped by
 * environment, tenant, licence and expectation. Ages are also measured on a monotonic clock, so a wall clock set
 * backwards cannot extend an entry, and `clear()` also discards checks that were already in flight.
 */
export function createCachedVerifier(client: LicenChainClient, options: VerifyCacheOptions): CachedVerifier {
  const positive = options?.positiveTtlSeconds ?? 30;
  const negative = options?.negativeTtlSeconds ?? 5;
  const maxEntries = options?.maxEntries ?? 1000;
  if (typeof client?.verifyLicence !== 'function' || typeof options?.environment !== 'string' || !options.environment
    || !inRange(positive, 1, MAX_POSITIVE_TTL_SECONDS) || !inRange(negative, 0, MAX_NEGATIVE_TTL_SECONDS)
    || !Number.isInteger(maxEntries) || !inRange(maxEntries, 1, 100_000)) {
    throw new LicenChainConfigError('createCachedVerifier needs a client, an environment, positiveTtlSeconds 1-60, negativeTtlSeconds 0-10 and maxEntries 1-100000');
  }
  const now = options.now ?? (() => new Date());
  const monotonic = () => performance.now();
  const entries = new Map<string, { result: VerifyResult; insertedAt: number; expiresAt: number; insertedMono: number; maxAgeMs: number }>();
  let generation = 0;

  return {
    async verifyLicence(request) {
      if (typeof request?.tenant !== 'string' || !request.tenant) throw new LicenChainConfigError('tenant must identify your own tenant');
      const key = keyOf(options.environment, request);
      const hit = entries.get(key);
      const wall = now().getTime();
      // Valid only while wall time moved forward since insertion and the monotonic age is within the TTL.
      if (hit && wall >= hit.insertedAt && wall < hit.expiresAt && monotonic() - hit.insertedMono <= hit.maxAgeMs) {
        entries.delete(key);
        entries.set(key, hit); // most recently used
        return { ...structuredClone(hit.result), fromCache: true };
      }
      entries.delete(key);
      const started = generation;
      const { tenant: _tenant, ...verifyRequest } = request;
      const result = await client.verifyLicence(verifyRequest);
      const at = now().getTime();
      let expiresAt = Number.NaN;
      let maxAgeMs = 0;
      if (result.outcome === 'allowed') {
        maxAgeMs = positive * 1000;
        expiresAt = Math.min(at, result.licence.checkedAt.getTime()) + maxAgeMs; // the verdict's age counts from checkedAt
        if (result.licence.validUntil) expiresAt = Math.min(expiresAt, result.licence.validUntil.getTime());
      } else if (result.outcome === 'denied') {
        maxAgeMs = negative * 1000;
        expiresAt = at + maxAgeMs;
      }
      if (started === generation && expiresAt > at) { // a clear() during the call discards its result
        entries.set(key, { result: structuredClone(result), insertedAt: at, expiresAt, insertedMono: monotonic(), maxAgeMs });
        while (entries.size > maxEntries) entries.delete(entries.keys().next().value as string);
      }
      return { ...result, fromCache: false };
    },
    clear() { generation += 1; entries.clear(); },
  };
}
