/**
 * Server-only trust boundaries. These types are contracts, not an authentication
 * implementation. The unique-symbol brand prevents ordinary browser/request objects
 * from being passed as identities in TypeScript. A future approved adapter must
 * validate provider signature, issuer, audience, expiry and subject before issuing it.
 */
declare const verifiedIdentityBrand: unique symbol

export interface ProviderVerifiedIdentity {
  readonly issuer: string
  readonly subject: string
  readonly [verifiedIdentityBrand]: true
}

export interface TenantTarget {
  businessId: string
  branchId: string
}

/** Implemented only by a future server-side adapter backed by a separately approved provider. */
export interface IdentityVerifier {
  verifyRequest(): Promise<ProviderVerifiedIdentity | null>
}

export interface TenantRepository<TRecord, TId = string> {
  findById(scope: TenantTarget, id: TId): Promise<TRecord | null>
}
