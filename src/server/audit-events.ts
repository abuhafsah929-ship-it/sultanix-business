import { sql } from 'drizzle-orm'
import { auditEvents } from './db/schema'
import type { TenantTransaction } from './security/tenant-access'

export interface AuditEventInput {
  eventKey: string
  resourceType: string
  resourceId?: string
  /** Supply only allowlisted, non-secret metadata. */
  eventData?: Record<string, unknown>
}

/** Append an audit record using database-verified transaction context, not request-supplied tenant IDs. */
export async function appendAuditEvent(transaction: TenantTransaction, event: AuditEventInput) {
  await transaction.insert(auditEvents).values({
    businessId: sql<string>`sultanix.current_business_id()`,
    branchId: sql<string | null>`sultanix.current_branch_id()`,
    actorUserId: sql<string>`sultanix.current_user_id()`,
    eventKey: event.eventKey,
    resourceType: event.resourceType,
    resourceId: event.resourceId,
    eventData: event.eventData ?? {},
  })
}
