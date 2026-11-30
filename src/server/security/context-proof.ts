import { createHmac, randomUUID } from 'node:crypto'
import { createServerOnlyFn } from '@tanstack/react-start'
import type { ProviderVerifiedIdentity, TenantTarget } from '../architecture'
import type { PermissionCode } from './permissions'
import { assertVerifiedIdentity } from './identity-boundary'

const CONTEXT_TTL_MS = 30_000

export interface SignedTenantContext {
  keyId: string
  payload: string
  signature: string
}

/**
 * Issues a short-lived DB capability only from the opaque identity returned by the
 * server-side verifier contract. The HMAC key is provisioned separately in the
 * server secret store and in sultanix.context_signing_keys; never expose it to SQL
 * callers, browser code, logs, or client bundles.
 */
export const signTenantContext = createServerOnlyFn((
  identity: ProviderVerifiedIdentity,
  target: TenantTarget,
  permission: PermissionCode,
): SignedTenantContext => {
  assertVerifiedIdentity(identity)
  const keyId = process.env.SULTANIX_CONTEXT_KEY_ID
  const keyText = process.env.SULTANIX_CONTEXT_SIGNING_KEY
  if (!keyId || !keyText) {
    throw new Error('Tenant authorization signing key is not configured.')
  }
  const key = Buffer.from(keyText, 'base64')
  if (key.length < 32) throw new Error('Tenant authorization signing key must contain at least 256 bits.')

  const issuedAt = Date.now()
  const expiresAt = issuedAt + CONTEXT_TTL_MS
  // JSON tuple encoding is deliberately fixed and mirrored by the SQL verifier.
  const payload = JSON.stringify([
    1,
    identity.issuer,
    identity.subject,
    target.businessId,
    target.branchId,
    permission,
    issuedAt,
    expiresAt,
    randomUUID(),
  ])
  const signature = createHmac('sha256', key).update(payload, 'utf8').digest('hex')
  return { keyId, payload, signature }
})

