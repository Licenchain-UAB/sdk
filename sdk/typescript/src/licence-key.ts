/**
 * Canonical licence identity `<chainId>:<contract lower-case>:<tokenId decimal>` (LicenChain licence-identity.ts).
 * The same identity appears in Verify, Request Status and `licence.issued`.
 */
const KEY = /^([1-9][0-9]{0,14}):(0x[0-9a-fA-F]{40}):(0|[1-9][0-9]{0,77})$/;
const UINT256_MAX = (BigInt(1) << BigInt(256)) - BigInt(1);

export interface LicenceKeyParts {
  key: string;
  chainId: number;
  contractAddress: string;
  tokenId: string;
}

/** Parses and canonicalises a licence key; null when it is not a valid canonical identity. */
export function parseLicenceKey(input: unknown): LicenceKeyParts | null {
  if (typeof input !== 'string' || input.length > 200) return null;
  const match = KEY.exec(input);
  if (!match) return null;
  const [, chain, contract, token] = match as unknown as [string, string, string, string];
  const chainId = Number(chain);
  if (!Number.isSafeInteger(chainId) || BigInt(token) > UINT256_MAX) return null;
  const contractAddress = contract.toLowerCase();
  return { key: `${chainId}:${contractAddress}:${token}`, chainId, contractAddress, tokenId: token };
}

/** Log-safe correlation id of a licence key (first 12 hex chars of its SHA-256); never log the key itself. */
export async function licenceFingerprint(licenceKey: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(licenceKey));
  return Array.from(new Uint8Array(digest).slice(0, 6), (b) => b.toString(16).padStart(2, '0')).join('');
}
