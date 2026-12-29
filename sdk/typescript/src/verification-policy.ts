import { validUnicode } from './verification-controls.ts';
import { LicenChainConfigError } from './config.ts';

/** Seller policy may only tighten the built-in freshness/evidence checks. */
export interface VerificationPolicy {
  maxResponseAgeSeconds?: number;
  maxFutureSkewSeconds?: number;
  requireValidityDates?: boolean;
  strictJson?: boolean;
  requireExpectedIdentityFields?: boolean;
}

export const STRICT_VERIFICATION_POLICY: Readonly<VerificationPolicy> = Object.freeze({
  maxResponseAgeSeconds: 60, maxFutureSkewSeconds: 0, requireValidityDates: true, strictJson: true,
});

export function resolveVerificationPolicy(...policies: (VerificationPolicy | undefined)[]): Required<VerificationPolicy> {
  const resolved = {
    maxResponseAgeSeconds: 120, maxFutureSkewSeconds: 60, requireValidityDates: false,
    strictJson: false, requireExpectedIdentityFields: false,
  };
  for (const policy of policies) {
    if (policy === undefined) continue;
    if (!policy || typeof policy !== 'object' || Array.isArray(policy)) throw new LicenChainConfigError('invalid verification policy');
    for (const key of ['maxResponseAgeSeconds', 'maxFutureSkewSeconds'] as const) {
      const v = policy[key];
      const upper = key === 'maxResponseAgeSeconds' ? 120 : 60;
      const lower = key === 'maxResponseAgeSeconds' ? 1 : 0;
      if (v !== undefined) {
        if (!Number.isInteger(v) || v < lower || v > upper) throw new LicenChainConfigError('invalid verification policy bound');
        resolved[key] = Math.min(resolved[key], v);
      }
    }
    for (const key of ['requireValidityDates', 'strictJson', 'requireExpectedIdentityFields'] as const) {
      const v = policy[key];
      if (v !== undefined && typeof v !== 'boolean') throw new LicenChainConfigError('invalid verification policy flag');
      resolved[key] ||= v === true;
    }
  }
  return resolved;
}

/** JSON.parse first checks grammar; scan the valid source to reject duplicate object keys (including escapes). */
export function parseStrictJson(text: string): unknown {
  try {
    const value: unknown = JSON.parse(text);
    const valid = (v: unknown): boolean => typeof v === 'string' ? validUnicode(v) : typeof v === 'number' ? Number.isFinite(v) :
      Array.isArray(v) ? v.every(valid) : v !== null && typeof v === 'object' ? Object.entries(v).every(([k, item]) => validUnicode(k) && valid(item)) : true;
    if (!valid(value)) return undefined;
    const stack: (Set<string> | null)[] = [];
    for (const m of text.matchAll(/"(?:\\.|[^"\\])*"|[{}\[\]]/gs)) {
      const token = m[0];
      if (token === '{') stack.push(new Set());
      else if (token === '[') stack.push(null);
      else if (token === '}' || token === ']') stack.pop();
      else if (/^\s*:/.test(text.slice(m.index! + token.length))) {
        const keys = stack.at(-1);
        const key: string = JSON.parse(token);
        if (!keys || keys.has(key)) return undefined;
        keys.add(key);
      }
    }
    return value;
  } catch { return undefined; }
}
