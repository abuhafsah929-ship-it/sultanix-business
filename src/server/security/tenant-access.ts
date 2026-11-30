import { sql } from 'drizzle-orm'
import type { ServerDatabase } from '../db/client'
import { getServerDatabase } from '../db/client'
import type { ProviderVerifiedIdentity, TenantTarget } from '../architecture'
import type { PermissionCode } from './permissions'
import { signTenantContext } from './context-proof'
import { assertVerifiedIdentity } from './identity-boundary'

export type TenantTransaction = Parameters<Parameters<ServerDatabase['transaction']>[0]>[0]

/**
 * Opens a transaction-scoped tenant capability. The database verifies the signed
 * short-lived proof, then resolves live user/membership/branch/role grants. RLS
 * independently verifies the signed context and the operation-specific permission
 * for every SELECT/INSERT/UPDATE/DELETE statement inside the callback.
 *
 * Never pass browser identity claims here. The identity must come from an approved,
 * server-only IdentityVerifier. A branch/business selector is only a requested target.
 */
export async function withAuthorizedTenant<T>(
  identity: ProviderVerifiedIdentity,
  target: TenantTarget,
  requiredPermission: PermissionCode,
  work: (transaction: TenantTransaction) => Promise<T>,
): Promise<T> {
  assertVerifiedIdentity(identity)
  if (!identity.issuer.trim() || !identity.subject.trim()) {
    throw new Error('A provider-verified identity is required for tenant access.')
  }

  const proof = signTenantContext(identity, target, requiredPermission)
  return getServerDatabase().transaction(async (transaction) => {
    await transaction.execute(sql`
      SELECT sultanix.authorize_tenant_context(
        ${proof.keyId}, ${proof.payload}, ${proof.signature}
      )
    `)

    return work(transaction)
  })
}
