import { createServerOnlyFn } from '@tanstack/react-start'
import type { ProviderVerifiedIdentity } from '../architecture'

// Deliberately private and empty until an approved provider-specific verifier is
// implemented and reviewed. There is no public factory, adapter base class, or
// issuer hook that can bless arbitrary server- or browser-supplied claims.
const verifiedIdentities = new WeakSet<object>()

/**
 * Runtime guard at privileged server boundaries. Today it fails closed for every
 * value because no authentication provider or verified-identity issuer is configured.
 * After provider approval, add the verifier and its private identity issuance path
 * inside this module; never export a general-purpose claims-to-identity factory.
 */
export const assertVerifiedIdentity = createServerOnlyFn((
  identity: ProviderVerifiedIdentity,
): void => {
  if (!identity || typeof identity !== 'object' || !verifiedIdentities.has(identity)) {
    throw new Error('Identity must come from the approved server-side identity verifier.')
  }
})
