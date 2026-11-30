import { sql } from 'drizzle-orm'
import {
  boolean,
  char,
  check,
  foreignKey,
  index,
  integer,
  jsonb,
  numeric,
  pgEnum,
  pgTable,
  primaryKey,
  text,
  timestamp,
  unique,
  uniqueIndex,
  uuid,
} from 'drizzle-orm/pg-core'

export const membershipStatus = pgEnum('membership_status', ['active', 'suspended', 'revoked'])
export const branchStatus = pgEnum('branch_status', ['active', 'inactive'])
export const financialRecordType = pgEnum('financial_record_type', ['income', 'expense', 'transfer'])

/** Global user identity. Authentication is delegated to a separately approved provider. */
export const users = pgTable('users', {
  id: uuid('id').defaultRandom().primaryKey(),
  displayName: text('display_name').notNull(),
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  disabledAt: timestamp('disabled_at', { withTimezone: true }),
}).enableRLS()

/** Provider subject mapping only. Passwords and provider tokens are never stored here. */
export const userIdentities = pgTable('user_identities', {
  id: uuid('id').defaultRandom().primaryKey(),
  userId: uuid('user_id').notNull().references(() => users.id, { onDelete: 'cascade' }),
  issuer: text('issuer').notNull(),
  subject: text('subject').notNull(),
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
}, (table) => [
  uniqueIndex('user_identities_issuer_subject_uidx').on(table.issuer, table.subject),
  index('user_identities_user_id_idx').on(table.userId),
]).enableRLS()

export const businesses = pgTable('businesses', {
  id: uuid('id').defaultRandom().primaryKey(),
  displayName: text('display_name').notNull(),
  legalName: text('legal_name'),
  defaultCurrency: char('default_currency', { length: 3 }).notNull(),
  defaultLocale: text('default_locale').notNull().default('en'),
  createdByUserId: uuid('created_by_user_id').references(() => users.id, { onDelete: 'set null' }),
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
}, (table) => [
  check('businesses_currency_iso_code_check', sql`${table.defaultCurrency} ~ '^[A-Z]{3}$'`),
]).enableRLS()

export const branches = pgTable('branches', {
  id: uuid('id').defaultRandom().primaryKey(),
  businessId: uuid('business_id').notNull().references(() => businesses.id, { onDelete: 'cascade' }),
  code: text('code').notNull(),
  name: text('name').notNull(),
  status: branchStatus('status').notNull().default('active'),
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
}, (table) => [
  unique('branches_business_id_id_uq').on(table.businessId, table.id),
  uniqueIndex('branches_business_code_uidx').on(table.businessId, table.code),
  index('branches_business_status_idx').on(table.businessId, table.status),
]).enableRLS()

/** Each business receives its own built-in roles plus any custom roles it creates. */
export const roles = pgTable('roles', {
  id: uuid('id').defaultRandom().primaryKey(),
  businessId: uuid('business_id').notNull().references(() => businesses.id, { onDelete: 'cascade' }),
  name: text('name').notNull(),
  systemKey: text('system_key'),
  description: text('description'),
  isBuiltIn: boolean('is_built_in').notNull().default(false),
  createdByUserId: uuid('created_by_user_id').references(() => users.id, { onDelete: 'set null' }),
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
}, (table) => [
  unique('roles_business_id_id_uq').on(table.businessId, table.id),
  uniqueIndex('roles_business_name_uidx').on(table.businessId, table.name),
  uniqueIndex('roles_business_system_key_uidx').on(table.businessId, table.systemKey),
  check('roles_builtin_system_key_check', sql`(${table.isBuiltIn} = false) OR (${table.systemKey} IS NOT NULL)`),
]).enableRLS()

/** Permission catalog is global and contains identifiers/descriptions, never tenant data. */
export const permissions = pgTable('permissions', {
  code: text('code').primaryKey(),
  description: text('description').notNull(),
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
}).enableRLS()

export const rolePermissions = pgTable('role_permissions', {
  businessId: uuid('business_id').notNull(),
  roleId: uuid('role_id').notNull(),
  permissionCode: text('permission_code').notNull().references(() => permissions.code, { onDelete: 'cascade' }),
  grantedAt: timestamp('granted_at', { withTimezone: true }).defaultNow().notNull(),
}, (table) => [
  primaryKey({ columns: [table.businessId, table.roleId, table.permissionCode], name: 'role_permissions_pk' }),
  foreignKey({ name: 'role_permissions_business_role_fk', columns: [table.businessId, table.roleId], foreignColumns: [roles.businessId, roles.id] }).onDelete('cascade'),
  index('role_permissions_role_idx').on(table.businessId, table.roleId),
]).enableRLS()

export const businessMemberships = pgTable('business_memberships', {
  id: uuid('id').defaultRandom().primaryKey(),
  businessId: uuid('business_id').notNull().references(() => businesses.id, { onDelete: 'cascade' }),
  userId: uuid('user_id').notNull().references(() => users.id, { onDelete: 'cascade' }),
  roleId: uuid('role_id').notNull(),
  status: membershipStatus('status').notNull().default('active'),
  createdByUserId: uuid('created_by_user_id').references(() => users.id, { onDelete: 'set null' }),
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
}, (table) => [
  uniqueIndex('business_memberships_business_user_uidx').on(table.businessId, table.userId),
  unique('business_memberships_business_id_id_uq').on(table.businessId, table.id),
  foreignKey({ name: 'business_memberships_business_role_fk', columns: [table.businessId, table.roleId], foreignColumns: [roles.businessId, roles.id] }).onDelete('restrict'),
  index('business_memberships_user_status_idx').on(table.userId, table.status),
]).enableRLS()

/** Branch access is granted per membership; roleId optionally narrows/overrides the business role. */
export const branchMemberships = pgTable('branch_memberships', {
  businessId: uuid('business_id').notNull(),
  branchId: uuid('branch_id').notNull(),
  membershipId: uuid('membership_id').notNull(),
  roleId: uuid('role_id'),
  status: membershipStatus('status').notNull().default('active'),
  grantedByUserId: uuid('granted_by_user_id').references(() => users.id, { onDelete: 'set null' }),
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
}, (table) => [
  primaryKey({ columns: [table.businessId, table.branchId, table.membershipId], name: 'branch_memberships_pk' }),
  foreignKey({ name: 'branch_memberships_business_branch_fk', columns: [table.businessId, table.branchId], foreignColumns: [branches.businessId, branches.id] }).onDelete('cascade'),
  foreignKey({ name: 'branch_memberships_business_membership_fk', columns: [table.businessId, table.membershipId], foreignColumns: [businessMemberships.businessId, businessMemberships.id] }).onDelete('cascade'),
  foreignKey({ name: 'branch_memberships_business_role_fk', columns: [table.businessId, table.roleId], foreignColumns: [roles.businessId, roles.id] }).onDelete('restrict'),
  index('branch_memberships_membership_status_idx').on(table.businessId, table.membershipId, table.status),
]).enableRLS()

export const customers = pgTable('customers', {
  id: uuid('id').defaultRandom().primaryKey(),
  businessId: uuid('business_id').notNull().references(() => businesses.id, { onDelete: 'cascade' }),
  branchId: uuid('branch_id').notNull(),
  displayName: text('display_name').notNull(),
  email: text('email'),
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
}, (table) => [
  uniqueIndex('customers_business_id_id_uidx').on(table.businessId, table.id),
  foreignKey({ name: 'customers_business_branch_fk', columns: [table.businessId, table.branchId], foreignColumns: [branches.businessId, branches.id] }).onDelete('restrict'),
  index('customers_business_branch_created_idx').on(table.businessId, table.branchId, table.createdAt),
]).enableRLS()

export const employees = pgTable('employees', {
  id: uuid('id').defaultRandom().primaryKey(),
  businessId: uuid('business_id').notNull().references(() => businesses.id, { onDelete: 'cascade' }),
  branchId: uuid('branch_id').notNull(),
  linkedUserId: uuid('linked_user_id').references(() => users.id, { onDelete: 'set null' }),
  displayName: text('display_name').notNull(),
  workEmail: text('work_email'),
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
}, (table) => [
  uniqueIndex('employees_business_id_id_uidx').on(table.businessId, table.id),
  foreignKey({ name: 'employees_business_branch_fk', columns: [table.businessId, table.branchId], foreignColumns: [branches.businessId, branches.id] }).onDelete('restrict'),
  foreignKey({ name: 'employees_business_linked_membership_fk', columns: [table.businessId, table.linkedUserId], foreignColumns: [businessMemberships.businessId, businessMemberships.userId] }).onDelete('restrict'),
  index('employees_business_branch_idx').on(table.businessId, table.branchId),
]).enableRLS()

export const inventoryItems = pgTable('inventory_items', {
  id: uuid('id').defaultRandom().primaryKey(),
  businessId: uuid('business_id').notNull().references(() => businesses.id, { onDelete: 'cascade' }),
  branchId: uuid('branch_id').notNull(),
  sku: text('sku').notNull(),
  name: text('name').notNull(),
  quantityOnHand: integer('quantity_on_hand').notNull().default(0),
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
}, (table) => [
  uniqueIndex('inventory_items_business_id_id_uidx').on(table.businessId, table.id),
  uniqueIndex('inventory_items_business_branch_sku_uidx').on(table.businessId, table.branchId, table.sku),
  foreignKey({ name: 'inventory_items_business_branch_fk', columns: [table.businessId, table.branchId], foreignColumns: [branches.businessId, branches.id] }).onDelete('restrict'),
  check('inventory_items_quantity_nonnegative_check', sql`${table.quantityOnHand} >= 0`),
  index('inventory_items_business_branch_idx').on(table.businessId, table.branchId),
]).enableRLS()

export const financialRecords = pgTable('financial_records', {
  id: uuid('id').defaultRandom().primaryKey(),
  businessId: uuid('business_id').notNull().references(() => businesses.id, { onDelete: 'cascade' }),
  branchId: uuid('branch_id').notNull(),
  referenceCode: text('reference_code').notNull(),
  recordType: financialRecordType('record_type').notNull(),
  amount: numeric('amount', { precision: 14, scale: 2 }).notNull(),
  currency: char('currency', { length: 3 }).notNull(),
  memo: text('memo'),
  recordedAt: timestamp('recorded_at', { withTimezone: true }).defaultNow().notNull(),
}, (table) => [
  uniqueIndex('financial_records_business_id_id_uidx').on(table.businessId, table.id),
  uniqueIndex('financial_records_business_branch_reference_uidx').on(table.businessId, table.branchId, table.referenceCode),
  foreignKey({ name: 'financial_records_business_branch_fk', columns: [table.businessId, table.branchId], foreignColumns: [branches.businessId, branches.id] }).onDelete('restrict'),
  check('financial_records_currency_iso_code_check', sql`${table.currency} ~ '^[A-Z]{3}$'`),
  index('financial_records_business_branch_date_idx').on(table.businessId, table.branchId, table.recordedAt),
]).enableRLS()

export const auditEvents = pgTable('audit_events', {
  id: uuid('id').defaultRandom().primaryKey(),
  businessId: uuid('business_id').notNull().references(() => businesses.id, { onDelete: 'restrict' }),
  branchId: uuid('branch_id'),
  actorUserId: uuid('actor_user_id').notNull().references(() => users.id, { onDelete: 'restrict' }),
  eventKey: text('event_key').notNull(),
  resourceType: text('resource_type').notNull(),
  resourceId: uuid('resource_id'),
  eventData: jsonb('event_data').$type<Record<string, unknown>>().notNull().default({}),
  occurredAt: timestamp('occurred_at', { withTimezone: true }).defaultNow().notNull(),
}, (table) => [
  foreignKey({ name: 'audit_events_business_branch_fk', columns: [table.businessId, table.branchId], foreignColumns: [branches.businessId, branches.id] }).onDelete('restrict'),
  foreignKey({ name: 'audit_events_business_actor_membership_fk', columns: [table.businessId, table.actorUserId], foreignColumns: [businessMemberships.businessId, businessMemberships.userId] }).onDelete('restrict'),
  index('audit_events_business_time_idx').on(table.businessId, table.occurredAt),
  index('audit_events_business_resource_idx').on(table.businessId, table.resourceType, table.resourceId),
]).enableRLS()
