import type { VerificationPolicy } from './verification-policy.ts';
import type { RevisionProtection } from './verification-controls.ts';

interface VerifyContext { policy?: VerificationPolicy; revisionProtection?: RevisionProtection }
const contexts = new WeakMap<object, VerifyContext>();
export function registerVerifierContext(verifier: object, context: VerifyContext): void {
  contexts.set(verifier, context);
}
export function verifierContext(verifier: object): VerifyContext | undefined {
  return contexts.get(verifier);
}
