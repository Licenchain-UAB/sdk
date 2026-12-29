import { LicenChainConfigError } from './config.ts';
import { parseLicenceKey } from './licence-key.ts';

export interface VerifyRateLimiter {
  /** Atomically reserve a single transport attempt, not a cache hit. */
  reserve(): boolean | Promise<boolean>;
}

export class FixedWindowRateLimiter implements VerifyRateLimiter {
  private start = Number.NaN;
  private count = 0;
  private last = Number.NaN;
  private readonly limit: number;
  private readonly windowMs: number;
  private readonly now: () => number;
  constructor(limit: number, windowSeconds: number, now: () => number = () => performance.now()) {
    if (!Number.isSafeInteger(limit) || limit < 1 || !Number.isFinite(windowSeconds) || windowSeconds <= 0 ||
      !Number.isFinite(windowSeconds * 1000) || typeof now !== 'function') throw new LicenChainConfigError('invalid Verify rate limit');
    this.limit = limit;
    this.windowMs = windowSeconds * 1000;
    this.now = now;
  }
  reserve(): boolean {
    const now = this.now();
    if (!Number.isFinite(now) || now < this.last) return false;
    this.last = now;
    if (!Number.isFinite(this.start) || now - this.start >= this.windowMs) { this.start = now; this.count = 0; }
    if (this.count >= this.limit) return false;
    this.count++;
    return true;
  }
}

export type ReferenceSecret = Uint8Array | string;
export const validUnicode = (value: string): boolean => !/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u.test(value);
const bytes = (secret: ReferenceSecret): Uint8Array<ArrayBuffer> =>
  typeof secret === 'string' ? new TextEncoder().encode(secret) : new Uint8Array(secret);

export function checkedReferenceSecret(secret: ReferenceSecret): Uint8Array<ArrayBuffer> {
  if (typeof secret !== 'string' && !(secret instanceof Uint8Array)) throw new LicenChainConfigError('HMAC secret is required');
  if (typeof secret === 'string' && !validUnicode(secret)) throw new LicenChainConfigError('invalid HMAC secret encoding');
  const copy = bytes(secret);
  if (copy.byteLength < 32) throw new LicenChainConfigError('HMAC secret must have at least 32 bytes');
  return copy;
}

/** Keyed, tenant-scoped reference. Stable only for the same secret and trusted environment/tenant/key. */
export async function licenceReference(secret: ReferenceSecret, environment: string, tenant: string, licenceKey: string): Promise<string> {
  if (typeof environment !== 'string' || !environment || typeof tenant !== 'string' || !tenant || !validUnicode(environment) || !validUnicode(tenant)) {
    throw new LicenChainConfigError('environment and tenant are required');
  }
  const parsed = parseLicenceKey(licenceKey);
  if (!parsed) throw new LicenChainConfigError('invalid licence key');
  const key = await crypto.subtle.importKey('raw', checkedReferenceSecret(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const message = new TextEncoder().encode(JSON.stringify([environment, tenant, parsed.key]));
  const signature = await crypto.subtle.sign('HMAC', key, message);
  return Array.from(new Uint8Array(signature), (b) => b.toString(16).padStart(2, '0')).join('');
}

export interface RevisionState { revision: number; withdrawn: boolean }

/** Atomic operation across independent verifiers: check/observe must serialize for each reference. */
export interface RevisionStore {
  observe(reference: string, revision: number, withdrawn: boolean, minimumRevision?: number): boolean | Promise<boolean>;
  check(reference: string, revision: number, minimumRevision?: number): boolean | Promise<boolean>;
}

function validReference(reference: string): void {
  if (typeof reference !== 'string' || !/^[0-9a-f]{64}$/.test(reference)) throw new LicenChainConfigError('invalid revision reference');
}
export function checkRevision(state: RevisionState | undefined, revision: number, minimumRevision = 1): boolean {
  if (!Number.isSafeInteger(revision) || revision < 1 || !Number.isSafeInteger(minimumRevision) || minimumRevision < 1) return false;
  return revision >= minimumRevision && (!state || revision > state.revision || (revision === state.revision && !state.withdrawn));
}
export function observeRevision(state: RevisionState | undefined, revision: number, withdrawn: boolean, minimumRevision = 1): { accepted: boolean; state: RevisionState | undefined } {
  if (!Number.isSafeInteger(revision) || revision < 1 || !Number.isSafeInteger(minimumRevision) || minimumRevision < 1 || typeof withdrawn !== 'boolean') return { accepted: false, state };
  if (!state || minimumRevision > state.revision) state = {revision: minimumRevision, withdrawn: false};
  if (revision < state.revision) return { accepted: false, state };
  const next = { revision, withdrawn: withdrawn || (state?.revision === revision && state.withdrawn === true) };
  return { accepted: !next.withdrawn, state: next };
}

export class InMemoryRevisionStore implements RevisionStore {
  private readonly states = new Map<string, RevisionState>();
  observe(reference: string, revision: number, withdrawn: boolean, minimumRevision?: number): boolean {
    validReference(reference);
    const next = observeRevision(this.states.get(reference), revision, withdrawn, minimumRevision);
    if (next.state) this.states.set(reference, next.state);
    return next.accepted;
  }
  check(reference: string, revision: number, minimumRevision?: number): boolean {
    validReference(reference);
    return checkRevision(this.states.get(reference), revision, minimumRevision);
  }
}

/** Structural subset of Node's DatabaseSync. Caller supplies an opened SQLite connection; no Node import in portable SDK. The table and HMAC scope match the Python implementation, allowing a shared SQLite file with the same secret and trusted scope. */
export interface SQLiteDatabase {
  exec(sql: string): unknown;
  prepare(sql: string): {
    get(...values: (string | number)[]): unknown;
    run(...values: (string | number)[]): unknown;
  };
}

export class SQLiteRevisionStore implements RevisionStore {
  private readonly database: SQLiteDatabase;
  constructor(database: SQLiteDatabase) {
    this.database = database;
    database.exec('CREATE TABLE IF NOT EXISTS lc_verify_revisions (scope TEXT PRIMARY KEY, revision INTEGER NOT NULL CHECK(revision BETWEEN 1 AND 9007199254740991), withdrawn INTEGER NOT NULL CHECK(withdrawn IN (0, 1)))');
  }
  private read(reference: string): RevisionState | undefined {
    const row = this.database.prepare('SELECT revision, withdrawn FROM lc_verify_revisions WHERE scope = ?').get(reference) as { revision: number; withdrawn: number } | undefined;
    if (!row) return undefined;
    if (!Number.isSafeInteger(row.revision) || row.revision < 1 || (row.withdrawn !== 0 && row.withdrawn !== 1)) throw new Error('revision state invalid');
    return { revision: row.revision, withdrawn: row.withdrawn === 1 };
  }
  observe(reference: string, revision: number, withdrawn: boolean, minimumRevision?: number): boolean {
    validReference(reference);
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const next = observeRevision(this.read(reference), revision, withdrawn, minimumRevision);
      if (next.state) this.database.prepare('INSERT INTO lc_verify_revisions(scope,revision,withdrawn) VALUES(?,?,?) ON CONFLICT(scope) DO UPDATE SET revision=excluded.revision, withdrawn=excluded.withdrawn').run(reference, next.state.revision, Number(next.state.withdrawn));
      this.database.exec('COMMIT');
      return next.accepted;
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
  }
  check(reference: string, revision: number, minimumRevision?: number): boolean {
    validReference(reference);
    return checkRevision(this.read(reference), revision, minimumRevision);
  }
}

export interface RevisionProtection { environment: string; referenceSecret: ReferenceSecret; store: RevisionStore }

export function resolvedRevisionProtection(options: RevisionProtection | undefined): RevisionProtection | undefined {
  if (options === undefined) return undefined;
  if (!options || typeof options.environment !== 'string' || !options.environment || typeof options.store?.observe !== 'function' ||
    typeof options.store.check !== 'function') throw new LicenChainConfigError('invalid revision protection');
  return { environment: options.environment, referenceSecret: checkedReferenceSecret(options.referenceSecret), store: options.store };
}
