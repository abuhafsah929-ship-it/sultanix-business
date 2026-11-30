import { createHmac, randomUUID } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { PGlite } from '@electric-sql/pglite'
import { pgcrypto } from '@electric-sql/pglite/contrib/pgcrypto'
import { drizzle } from 'drizzle-orm/pglite'
import { migrate } from 'drizzle-orm/pglite/migrator'
import { resolve } from 'node:path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { builtInRolePresets } from '../security/role-presets'
import type { IdentityVerifier, ProviderVerifiedIdentity } from '../architecture'
import { assertVerifiedIdentity } from '../security/identity-boundary'
import * as identityBoundary from '../security/identity-boundary'
import { withAuthorizedTenant } from '../security/tenant-access'
import {
  assertTenantPolicyCatalog,
  assertTenantRelationSecurity,
} from '../../../scripts/tenant-policy-contract.mjs'
import { canonicalTenantFunctionAcl } from '../../../scripts/auth-catalog-contract.mjs'

const ids = {
  userOwner: '10000000-0000-4000-8000-000000000001',
  userStaff: '10000000-0000-4000-8000-000000000002',
  userUnassigned: '10000000-0000-4000-8000-000000000003',
  userRoleManager: '10000000-0000-4000-8000-000000000004',
  userMembershipManager: '10000000-0000-4000-8000-000000000005',
  userDualManager: '10000000-0000-4000-8000-000000000006',
  businessA: '20000000-0000-4000-8000-000000000001',
  businessB: '20000000-0000-4000-8000-000000000002',
  branchA1: '30000000-0000-4000-8000-000000000001',
  branchA2: '30000000-0000-4000-8000-000000000002',
  branchB1: '30000000-0000-4000-8000-000000000003',
  roleAOwner: '40000000-0000-4000-8000-000000000001',
  roleASales: '40000000-0000-4000-8000-000000000002',
  roleACustom: '40000000-0000-4000-8000-000000000003',
  roleBOwner: '40000000-0000-4000-8000-000000000004',
  roleARoleManager: '40000000-0000-4000-8000-000000000005',
  roleAMembershipManager: '40000000-0000-4000-8000-000000000006',
  roleADualManager: '40000000-0000-4000-8000-000000000007',
  roleAPrivilegedTarget: '40000000-0000-4000-8000-000000000008',
  membershipOwnerA: '50000000-0000-4000-8000-000000000001',
  membershipOwnerB: '50000000-0000-4000-8000-000000000002',
  membershipStaffA: '50000000-0000-4000-8000-000000000003',
  membershipRoleManagerA: '50000000-0000-4000-8000-000000000004',
  membershipManagerA: '50000000-0000-4000-8000-000000000005',
  membershipDualManagerA: '50000000-0000-4000-8000-000000000006',
  customerA1: '60000000-0000-4000-8000-000000000001',
  customerA2: '60000000-0000-4000-8000-000000000002',
  customerB1: '60000000-0000-4000-8000-000000000003',
}

const signingKeyId = 'pglite-synthetic-test-key'
const signingKey = Buffer.from('synthetic-only-test-signing-secret-with-at-least-256-bits')
const client = new PGlite({ extensions: { pgcrypto } })
const db = drizzle(client)
const migrationsFolder = resolve(process.cwd(), 'drizzle')
const authMigrationSql = readFileSync(resolve(migrationsFolder, '0004_auth-isolated-storage.sql'), 'utf8')
const authPostconditionStart = authMigrationSql.indexOf('DO $auth_postcondition$')
const authPostconditionEnd = authMigrationSql.indexOf('$auth_postcondition$;', authPostconditionStart)
const authPostcondition = authMigrationSql.slice(authPostconditionStart, authPostconditionEnd + '$auth_postcondition$;'.length)

function signedProof(
  subject: string,
  businessId: string,
  branchId: string,
  permission: string,
) {
  const issuedAt = Date.now()
  const payload = JSON.stringify([
    1,
    'https://identity.example.test',
    subject,
    businessId,
    branchId,
    permission,
    issuedAt,
    issuedAt + 30_000,
    randomUUID(),
  ])
  const signature = createHmac('sha256', signingKey).update(payload, 'utf8').digest('hex')
  return { keyId: signingKeyId, payload, signature }
}

async function asRuntimeRole<T>(run: () => Promise<T>): Promise<T> {
  await client.query('BEGIN')
  try {
    await client.query('SET LOCAL ROLE sultanix_app')
    const value = await run()
    await client.query('COMMIT')
    return value
  } catch (error) {
    await client.query('ROLLBACK')
    throw error
  }
}

async function asRuntimeRoleRollback<T>(run: () => Promise<T>): Promise<T> {
  await client.query('BEGIN')
  try {
    await client.query('SET LOCAL ROLE sultanix_app')
    const value = await run()
    await client.query('ROLLBACK')
    return value
  } catch (error) {
    await client.query('ROLLBACK')
    throw error
  }
}

async function authorize(
  subject: string,
  businessId: string,
  branchId: string,
  permission: string,
) {
  const proof = signedProof(subject, businessId, branchId, permission)
  return client.query(
    `SELECT sultanix.authorize_tenant_context($1, $2, $3) AS user_id`,
    [proof.keyId, proof.payload, proof.signature],
  )
}

beforeAll(async () => {
  // Role creation is test-only. Production role lifecycle is an explicit DBA task.
  await client.exec(`
    CREATE ROLE sultanix_app NOLOGIN NOSUPERUSER NOBYPASSRLS;
    CREATE ROLE sultanix_auth_app NOLOGIN NOSUPERUSER NOBYPASSRLS;
    CREATE ROLE sultanix_context_owner NOLOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS;
    CREATE ROLE sultanix_migrator NOLOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS;
    CREATE ROLE sultanix_auth_login LOGIN INHERIT NOSUPERUSER NOBYPASSRLS;
    CREATE ROLE sultanix_tenant_login LOGIN INHERIT NOSUPERUSER NOBYPASSRLS;
    GRANT sultanix_auth_app TO sultanix_auth_login WITH INHERIT TRUE, SET FALSE;
    GRANT sultanix_app TO sultanix_tenant_login WITH INHERIT TRUE, SET FALSE;
    GRANT sultanix_context_owner TO sultanix_migrator;
    GRANT CREATE ON DATABASE postgres TO sultanix_migrator;
    GRANT USAGE, CREATE ON SCHEMA public TO sultanix_migrator;
    CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public;
  `)
  // Migrations must execute as the non-login migration owner; the dedicated
  // runner separately verifies the real restricted LOGIN that can assume it.
  await client.exec('SET ROLE sultanix_migrator;')
  await migrate(db, { migrationsFolder })
  await migrate(db, { migrationsFolder })
  await client.exec('RESET ROLE;')
  await client.query(
    `INSERT INTO sultanix.context_signing_keys (key_id, secret) VALUES ($1, $2)`,
    [signingKeyId, signingKey],
  )

  await client.exec(`
    INSERT INTO public.users (id, display_name) VALUES
      ('${ids.userOwner}', 'Synthetic Owner'),
      ('${ids.userStaff}', 'Synthetic Staff'),
      ('${ids.userUnassigned}', 'Synthetic Unassigned User'),
      ('${ids.userRoleManager}', 'Synthetic Role Manager'),
      ('${ids.userMembershipManager}', 'Synthetic Membership Manager'),
      ('${ids.userDualManager}', 'Synthetic Dual Manager');
    INSERT INTO public.businesses (id, display_name, default_currency) VALUES
      ('${ids.businessA}', 'Synthetic Business A', 'NGN'),
      ('${ids.businessB}', 'Synthetic Business B', 'USD');
    INSERT INTO public.branches (id, business_id, code, name) VALUES
      ('${ids.branchA1}', '${ids.businessA}', 'A-01', 'A branch one'),
      ('${ids.branchA2}', '${ids.businessA}', 'A-02', 'A branch two'),
      ('${ids.branchB1}', '${ids.businessB}', 'B-01', 'B branch one');
    INSERT INTO public.roles (id, business_id, name, system_key, is_built_in) VALUES
      ('${ids.roleAOwner}', '${ids.businessA}', 'Owner', 'owner', true),
      ('${ids.roleASales}', '${ids.businessA}', 'Sales Staff', 'sales_staff', true),
      ('${ids.roleACustom}', '${ids.businessA}', 'Branch Auditor', null, false),
      ('${ids.roleBOwner}', '${ids.businessB}', 'Owner', 'owner', true),
      ('${ids.roleARoleManager}', '${ids.businessA}', 'Role Manager', null, false),
      ('${ids.roleAMembershipManager}', '${ids.businessA}', 'Membership Manager', null, false),
      ('${ids.roleADualManager}', '${ids.businessA}', 'Dual Manager', null, false),
      ('${ids.roleAPrivilegedTarget}', '${ids.businessA}', 'Synthetic Finance Role', null, false);
    INSERT INTO public.user_identities (user_id, issuer, subject) VALUES
      ('${ids.userOwner}', 'https://identity.example.test', 'synthetic-owner-subject'),
      ('${ids.userStaff}', 'https://identity.example.test', 'synthetic-staff-subject'),
      ('${ids.userRoleManager}', 'https://identity.example.test', 'synthetic-role-manager'),
      ('${ids.userMembershipManager}', 'https://identity.example.test', 'synthetic-membership-manager'),
      ('${ids.userDualManager}', 'https://identity.example.test', 'synthetic-dual-manager');
    INSERT INTO public.role_permissions (business_id, role_id, permission_code) VALUES
      ('${ids.businessA}', '${ids.roleAOwner}', 'business.read'),
      ('${ids.businessA}', '${ids.roleAOwner}', 'customers.read'),
      ('${ids.businessA}', '${ids.roleAOwner}', 'customers.write'),
      ('${ids.businessA}', '${ids.roleAOwner}', 'finance.read'),
      ('${ids.businessA}', '${ids.roleAOwner}', 'finance.write'),
      ('${ids.businessA}', '${ids.roleAOwner}', 'audit.read'),
      ('${ids.businessA}', '${ids.roleAOwner}', 'roles.manage'),
      ('${ids.businessA}', '${ids.roleAOwner}', 'membership.manage'),
      ('${ids.businessA}', '${ids.roleASales}', 'business.read'),
      ('${ids.businessA}', '${ids.roleASales}', 'customers.read'),
      ('${ids.businessA}', '${ids.roleASales}', 'sales.read'),
      ('${ids.businessA}', '${ids.roleACustom}', 'business.read'),
      ('${ids.businessA}', '${ids.roleACustom}', 'customers.read'),
      ('${ids.businessA}', '${ids.roleACustom}', 'audit.read'),
      ('${ids.businessA}', '${ids.roleARoleManager}', 'roles.manage'),
      ('${ids.businessA}', '${ids.roleAMembershipManager}', 'membership.manage'),
      ('${ids.businessA}', '${ids.roleAMembershipManager}', 'membership.read'),
      ('${ids.businessA}', '${ids.roleADualManager}', 'roles.manage'),
      ('${ids.businessA}', '${ids.roleADualManager}', 'membership.manage'),
      ('${ids.businessA}', '${ids.roleADualManager}', 'membership.read'),
      ('${ids.businessA}', '${ids.roleAPrivilegedTarget}', 'finance.read'),
      ('${ids.businessA}', '${ids.roleAPrivilegedTarget}', 'finance.write'),
      ('${ids.businessB}', '${ids.roleBOwner}', 'business.read'),
      ('${ids.businessB}', '${ids.roleBOwner}', 'customers.read');
    INSERT INTO public.business_memberships (id, business_id, user_id, role_id) VALUES
      ('${ids.membershipOwnerA}', '${ids.businessA}', '${ids.userOwner}', '${ids.roleAOwner}'),
      ('${ids.membershipOwnerB}', '${ids.businessB}', '${ids.userOwner}', '${ids.roleBOwner}'),
      ('${ids.membershipStaffA}', '${ids.businessA}', '${ids.userStaff}', '${ids.roleASales}'),
      ('${ids.membershipRoleManagerA}', '${ids.businessA}', '${ids.userRoleManager}', '${ids.roleARoleManager}'),
      ('${ids.membershipManagerA}', '${ids.businessA}', '${ids.userMembershipManager}', '${ids.roleAMembershipManager}'),
      ('${ids.membershipDualManagerA}', '${ids.businessA}', '${ids.userDualManager}', '${ids.roleADualManager}');
    INSERT INTO public.branch_memberships (business_id, branch_id, membership_id, role_id) VALUES
      ('${ids.businessA}', '${ids.branchA1}', '${ids.membershipOwnerA}', null),
      ('${ids.businessA}', '${ids.branchA2}', '${ids.membershipOwnerA}', null),
      ('${ids.businessB}', '${ids.branchB1}', '${ids.membershipOwnerB}', null),
      ('${ids.businessA}', '${ids.branchA1}', '${ids.membershipStaffA}', '${ids.roleASales}'),
      ('${ids.businessA}', '${ids.branchA2}', '${ids.membershipStaffA}', '${ids.roleACustom}'),
      ('${ids.businessA}', '${ids.branchA1}', '${ids.membershipRoleManagerA}', null),
      ('${ids.businessA}', '${ids.branchA1}', '${ids.membershipManagerA}', null),
      ('${ids.businessA}', '${ids.branchA1}', '${ids.membershipDualManagerA}', null);
    INSERT INTO public.customers (id, business_id, branch_id, display_name) VALUES
      ('${ids.customerA1}', '${ids.businessA}', '${ids.branchA1}', 'A1 Synthetic Customer'),
      ('${ids.customerA2}', '${ids.businessA}', '${ids.branchA2}', 'A2 Synthetic Customer'),
      ('${ids.customerB1}', '${ids.businessB}', '${ids.branchB1}', 'B1 Synthetic Customer');
  `)
})

afterAll(async () => {
  await client.close()
})

describe('PostgreSQL tenant foundation migrations and signed RLS', () => {
  it('applies all migrations repeatably, preserves policy catalog, and seeds permissions once', async () => {
    const migrationRows = await client.query<{ count: number }>(
      'SELECT count(*)::int AS count FROM drizzle.__drizzle_migrations',
    )
    const permissions = await client.query<{ count: number }>(
      'SELECT count(*)::int AS count FROM public.permissions',
    )
    const policies = await client.query<{ count: number }>(
      "SELECT count(*)::int AS count FROM pg_policies WHERE schemaname = 'public'",
    )
    expect(migrationRows.rows[0]?.count).toBe(5)
    expect(permissions.rows[0]?.count).toBe(19)
    expect(policies.rows[0]?.count).toBeGreaterThanOrEqual(40)
    const customerCommands = await client.query<{ cmd: string }>(`
      SELECT DISTINCT cmd FROM pg_policies
      WHERE schemaname = 'public' AND tablename = 'customers'
        AND NOT ('sultanix_migrator' = ANY (roles)) ORDER BY cmd
    `)
    const auditCommands = await client.query<{ cmd: string }>(`
      SELECT DISTINCT cmd FROM pg_policies
      WHERE schemaname = 'public' AND tablename = 'audit_events'
        AND NOT ('sultanix_migrator' = ANY (roles)) ORDER BY cmd
    `)
    expect(customerCommands.rows.map((row) => row.cmd)).toEqual(['DELETE', 'INSERT', 'SELECT', 'UPDATE'])
    expect(auditCommands.rows.map((row) => row.cmd)).toEqual(['INSERT', 'SELECT'])
  })

  it('verifies exact tenant table RLS flags and complete policy catalog after migrations', async () => {
    const relations = await client.query<{
      object_name: string; relkind: string; relrowsecurity: boolean; relforcerowsecurity: boolean;
    }>(`
      SELECT n.nspname || '.' || c.relname AS object_name, c.relkind::text AS relkind,
        c.relrowsecurity, c.relforcerowsecurity
      FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
      WHERE n.nspname IN ('public', 'sultanix') AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
    `)
    assertTenantRelationSecurity(relations.rows)
    const policies = await client.query<{
      schemaname: string; tablename: string; policyname: string; cmd: string;
      roles: string[]; permissive: boolean; qual: string | null; with_check: string | null;
    }>(`
      SELECT schemaname, tablename, policyname, cmd, roles, permissive, qual, with_check
      FROM pg_policies WHERE schemaname IN ('public', 'sultanix')
    `)
    assertTenantPolicyCatalog(policies.rows)
  })

  it('rolls back a failed migration 0004 catalog postcondition in the same transaction', async () => {
    expect(authPostconditionStart).toBeGreaterThanOrEqual(0)
    await client.exec('BEGIN; SET LOCAL ROLE sultanix_migrator; CREATE TABLE auth.rollback_probe(id integer);')
    await expect(client.exec(authPostcondition)).rejects.toThrow(/exact relation\/index inventory/)
    await client.exec('ROLLBACK;')
    const rolledBack = await client.query<{ relation_name: string | null }>(`
      SELECT to_regclass('auth.rollback_probe')::text AS relation_name
    `)
    expect(rolledBack.rows[0]?.relation_name).toBeNull()
  })

  it('rejects a non-unique replacement for an auth index intended to be unique', async () => {
    await client.exec(`
      BEGIN;
      SET LOCAL ROLE sultanix_migrator;
      DROP INDEX auth.auth_user_email_uidx;
      CREATE INDEX auth_user_email_uidx ON auth."user" ("email");
    `)
    await expect(client.exec(authPostcondition)).rejects.toThrow(/unique-index inventory or table mappings/)
    await client.exec('ROLLBACK;')
    const restored = await client.query<{ is_unique: boolean }>(`
      SELECT ix.indisunique AS is_unique
      FROM pg_catalog.pg_index ix
      JOIN pg_catalog.pg_class index_class ON index_class.oid = ix.indexrelid
      JOIN pg_catalog.pg_namespace n ON n.oid = index_class.relnamespace
      WHERE n.nspname = 'auth' AND index_class.relname = 'auth_user_email_uidx'
    `)
    expect(restored.rows[0]?.is_unique).toBe(true)
  })

  it('uses non-login, non-superuser, non-BYPASSRLS runtime and context-owner roles with forced RLS', async () => {
    const role = await client.query<{
      rolname: string; rolsuper: boolean; rolbypassrls: boolean; rolcanlogin: boolean;
      rolcreaterole: boolean; rolcreatedb: boolean; rolreplication: boolean; rolinherit: boolean;
    }>(`
      SELECT rolname, rolsuper, rolbypassrls, rolcanlogin, rolcreaterole, rolcreatedb, rolreplication, rolinherit
      FROM pg_roles WHERE rolname IN ('sultanix_app', 'sultanix_context_owner', 'sultanix_migrator') ORDER BY rolname
    `)
    expect(role.rows).toHaveLength(3)
    for (const item of role.rows) {
      expect(item.rolsuper).toBe(false)
      expect(item.rolbypassrls).toBe(false)
      expect(item.rolcanlogin).toBe(false)
      expect(item.rolcreaterole).toBe(false)
      expect(item.rolcreatedb).toBe(false)
      expect(item.rolreplication).toBe(false)
    }
    expect(role.rows.find((item) => item.rolname === 'sultanix_migrator')?.rolinherit).toBe(false)
    expect(role.rows.find((item) => item.rolname === 'sultanix_context_owner')?.rolinherit).toBe(false)
    const tables = await client.query<{ count: number }>(`
      SELECT count(*)::int AS count FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
      WHERE n.nspname = 'public' AND c.relkind = 'r' AND c.relrowsecurity AND c.relforcerowsecurity
    `)
    expect(tables.rows[0]?.count).toBe(14)
    const temporarySchemaPrivilege = await client.query<{ context_owner_can_create: boolean }>(`
      SELECT has_schema_privilege('sultanix_context_owner', 'sultanix', 'CREATE') AS context_owner_can_create
    `)
    expect(temporarySchemaPrivilege.rows[0]?.context_owner_can_create).toBe(false)
    const identityPrivileges = await client.query<{ has_select: boolean }>(`
      SELECT has_table_privilege('sultanix_app', 'public.users', 'SELECT')
        OR has_table_privilege('sultanix_app', 'public.user_identities', 'SELECT') AS has_select
    `)
    expect(identityPrivileges.rows[0]?.has_select).toBe(false)
    const elevatedMembership = await client.query<{ is_member: boolean }>(`
      SELECT pg_has_role('sultanix_app', 'sultanix_context_owner', 'MEMBER')
        OR pg_has_role('sultanix_app', 'sultanix_migrator', 'MEMBER') AS is_member
    `)
    expect(elevatedMembership.rows[0]?.is_member).toBe(false)
    const signingKeyPrivileges = await client.query<{ allowed: boolean }>(`
      SELECT has_table_privilege('sultanix_app', 'sultanix.context_signing_keys', 'SELECT') AS allowed
    `)
    expect(signingKeyPrivileges.rows[0]?.allowed).toBe(false)
  })

  it('isolates the Better Auth runtime role and forced-RLS auth schema from tenant tables', async () => {
    const authRole = await client.query<{
      rolname: string; rolsuper: boolean; rolbypassrls: boolean; rolcanlogin: boolean;
      rolcreaterole: boolean; rolcreatedb: boolean; rolreplication: boolean;
    }>(`
      SELECT rolname, rolsuper, rolbypassrls, rolcanlogin, rolcreaterole, rolcreatedb, rolreplication
      FROM pg_roles WHERE rolname = 'sultanix_auth_app'
    `)
    expect(authRole.rows).toHaveLength(1)
    expect(authRole.rows[0]).toMatchObject({
      rolname: 'sultanix_auth_app', rolsuper: false, rolbypassrls: false, rolcanlogin: false,
      rolcreaterole: false, rolcreatedb: false, rolreplication: false,
    })

    const protectedTables = await client.query<{ count: number }>(`
      SELECT count(*)::int AS count FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
      WHERE n.nspname = 'auth' AND c.relkind = 'r' AND c.relrowsecurity AND c.relforcerowsecurity
    `)
    expect(protectedTables.rows[0]?.count).toBe(5)

    const ownership = await client.query<{
      schema_owner: string
      tables_owned_by_migrator: number
    }>(`
      SELECT n.nspowner::regrole::text AS schema_owner,
        (SELECT count(*)::int FROM pg_class c
         WHERE c.relnamespace = n.oid AND c.relkind = 'r'
           AND c.relname IN ('user', 'account', 'session', 'verification', 'rateLimit')
           AND c.relowner = 'sultanix_migrator'::regrole) AS tables_owned_by_migrator
      FROM pg_namespace n WHERE n.nspname = 'auth'
    `)
    expect(ownership.rows[0]).toEqual({
      schema_owner: 'sultanix_migrator',
      tables_owned_by_migrator: 5,
    })

    const privileges = await client.query<{
      auth_can_read_user: boolean
      auth_can_write_account: boolean
      auth_can_read_tenant: boolean
      tenant_can_read_auth: boolean
      auth_can_create_schema: boolean
    }>(`
      SELECT
        has_table_privilege('sultanix_auth_app', 'auth.user', 'SELECT') AS auth_can_read_user,
        has_table_privilege('sultanix_auth_app', 'auth.account', 'INSERT') AS auth_can_write_account,
        has_table_privilege('sultanix_auth_app', 'public.users', 'SELECT')
          OR has_table_privilege('sultanix_auth_app', 'public.customers', 'SELECT') AS auth_can_read_tenant,
        has_table_privilege('sultanix_app', 'auth.user', 'SELECT')
          OR has_table_privilege('sultanix_app', 'auth.account', 'SELECT') AS tenant_can_read_auth,
        has_schema_privilege('sultanix_auth_app', 'auth', 'CREATE') AS auth_can_create_schema
    `)
    expect(privileges.rows[0]).toEqual({
      auth_can_read_user: true,
      auth_can_write_account: true,
      auth_can_read_tenant: false,
      tenant_can_read_auth: false,
      auth_can_create_schema: false,
    })

    const crossRoleMembership = await client.query<{ member: boolean }>(`
      SELECT pg_has_role('sultanix_auth_app', 'sultanix_app', 'MEMBER')
        OR pg_has_role('sultanix_auth_app', 'sultanix_context_owner', 'MEMBER')
        OR pg_has_role('sultanix_auth_app', 'sultanix_migrator', 'MEMBER')
        OR pg_has_role('sultanix_app', 'sultanix_auth_app', 'MEMBER') AS member
    `)
    expect(crossRoleMembership.rows[0]?.member).toBe(false)

    const runtimeLoginPaths = await client.query<{
      auth_inherits_auth_group: boolean
      auth_can_set_tenant: boolean
      tenant_can_inherit_auth: boolean
      tenant_can_set_auth: boolean
    }>(`
      SELECT
        pg_has_role('sultanix_auth_login', 'sultanix_auth_app', 'USAGE') AS auth_inherits_auth_group,
        pg_has_role('sultanix_auth_login', 'sultanix_app', 'MEMBER')
          OR pg_has_role('sultanix_auth_login', 'sultanix_migrator', 'MEMBER')
          OR pg_has_role('sultanix_auth_login', 'sultanix_context_owner', 'MEMBER') AS auth_can_set_tenant,
        pg_has_role('sultanix_tenant_login', 'sultanix_auth_app', 'USAGE') AS tenant_can_inherit_auth,
        pg_has_role('sultanix_tenant_login', 'sultanix_auth_app', 'MEMBER') AS tenant_can_set_auth
    `)
    expect(runtimeLoginPaths.rows[0]).toEqual({
      auth_inherits_auth_group: true,
      auth_can_set_tenant: false,
      tenant_can_inherit_auth: false,
      tenant_can_set_auth: false,
    })
    const runtimeMembershipOptions = await client.query<{
      member_role: string; granted_role: string; admin_option: boolean; inherit_option: boolean; set_option: boolean;
    }>(`
      SELECT member.rolname AS member_role, granted.rolname AS granted_role,
        m.admin_option, m.inherit_option, m.set_option
      FROM pg_auth_members m
      JOIN pg_roles member ON member.oid = m.member
      JOIN pg_roles granted ON granted.oid = m.roleid
      WHERE member.rolname IN ('sultanix_auth_login', 'sultanix_tenant_login')
      ORDER BY member.rolname
    `)
    expect(runtimeMembershipOptions.rows).toEqual([
      { member_role: 'sultanix_auth_login', granted_role: 'sultanix_auth_app', admin_option: false, inherit_option: true, set_option: false },
      { member_role: 'sultanix_tenant_login', granted_role: 'sultanix_app', admin_option: false, inherit_option: true, set_option: false },
    ])

    await client.query('BEGIN')
    await client.query('SET LOCAL ROLE sultanix_auth_app')
    await expect(client.query('SELECT id FROM auth."user"')).resolves.toMatchObject({ rows: [] })
    await expect(client.query('SELECT id FROM public.users')).rejects.toThrow()
    await client.query('ROLLBACK')

    await client.query('BEGIN')
    await client.query('SET LOCAL ROLE sultanix_app')
    await expect(client.query('SELECT id FROM auth."user"')).rejects.toThrow()
    await client.query('ROLLBACK')
  })

  it('keeps tenant-group table and function ACLs on their explicit allowlists', async () => {
    const relationPrivileges = await client.query<{ object_name: string; privileges: string[] }>(`
      SELECT n.nspname || '.' || c.relname AS object_name,
        ARRAY(SELECT p.privilege_name
          FROM unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', 'REFERENCES', 'TRIGGER']::text[]) p(privilege_name)
          WHERE has_table_privilege('sultanix_app', c.oid, p.privilege_name)
          ORDER BY p.privilege_name) AS privileges
      FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
      WHERE n.nspname IN ('public', 'sultanix') AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
    `)
    const privilegeMap = new Map(relationPrivileges.rows.map((row) => [row.object_name, row.privileges]))
    const dmlTables = [
      'businesses', 'branches', 'roles', 'role_permissions', 'business_memberships',
      'branch_memberships', 'customers', 'employees', 'inventory_items', 'financial_records',
    ]
    for (const table of dmlTables) {
      expect(privilegeMap.get(`public.${table}`)).toEqual(['DELETE', 'INSERT', 'SELECT', 'UPDATE'])
    }
    expect(privilegeMap.get('public.audit_events')).toEqual(['INSERT', 'SELECT'])
    for (const name of ['public.permissions', 'public.users', 'public.user_identities', 'sultanix.context_signing_keys']) {
      expect(privilegeMap.get(name)).toEqual([])
    }

    const functionGrants = await client.query<{ object_name: string; grantor: string; privilege_type: string; is_grantable: boolean }>(`
      SELECT n.nspname || '.' || p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ')' AS object_name,
        pg_get_userbyid(acl.grantor) AS grantor, acl.privilege_type, acl.is_grantable
      FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
      CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) acl
      WHERE n.nspname IN ('public', 'sultanix') AND acl.grantee = 'sultanix_app'::regrole
      ORDER BY object_name
    `)
    expect(functionGrants.rows.map((row) => canonicalTenantFunctionAcl(
      `${row.object_name}|${row.grantor}|${row.privilege_type}|${row.is_grantable}`,
    ))).toEqual([
      'sultanix.authorize_tenant_context(text, text, text)|sultanix_context_owner|EXECUTE|false',
      'sultanix.context_claim(integer)|sultanix_migrator|EXECUTE|false',
      'sultanix.context_valid()|sultanix_context_owner|EXECUTE|false',
      'sultanix.current_branch_id()|sultanix_migrator|EXECUTE|false',
      'sultanix.current_business_id()|sultanix_migrator|EXECUTE|false',
      'sultanix.current_permission()|sultanix_migrator|EXECUTE|false',
      'sultanix.current_user_id()|sultanix_context_owner|EXECUTE|false',
      'sultanix.reject_audit_truncate()|sultanix_migrator|EXECUTE|false',
    ])
  })

  it('stores provider subject references without passwords and restricts Viewer sensitive reads', async () => {
    const userColumns = await client.query<{ column_name: string }>(`
      SELECT column_name FROM information_schema.columns
      WHERE table_schema = 'public' AND table_name IN ('users', 'user_identities')
    `)
    expect(userColumns.rows.map((row) => row.column_name)).not.toContain('password')
    expect(builtInRolePresets.map((role) => role.name)).toEqual([
      'Owner', 'Administrator', 'Manager', 'Accountant', 'Sales Staff', 'Inventory Officer', 'Viewer',
    ])
    const viewer = builtInRolePresets.find((role) => role.systemKey === 'viewer')
    expect(viewer?.permissions).not.toContain('finance.read')
    expect(viewer?.permissions).not.toContain('membership.read')
    expect(viewer?.permissions).not.toContain('audit.read')
  })

  it('rejects plain objects, fabricated claims, and arbitrary verifier implementations', async () => {
    const fabricated = { issuer: 'https://identity.example.test', subject: 'synthetic-owner-subject' }
    expect(() => assertVerifiedIdentity(fabricated as ProviderVerifiedIdentity))
      .toThrow(/approved server-side identity verifier/)
    expect('ValidatedIdentityAdapter' in identityBoundary).toBe(false)

    const unauthorizedVerifier: IdentityVerifier = {
      verifyRequest: async () => fabricated as ProviderVerifiedIdentity,
    }
    const identity = await unauthorizedVerifier.verifyRequest()
    await expect(withAuthorizedTenant(
      identity!,
      { businessId: ids.businessA, branchId: ids.branchA1 },
      'customers.read',
      async () => undefined,
    )).rejects.toThrow(/approved server-side identity verifier/)
  })

  it('rejects forged custom-GUC tenant context and arbitrary authorization proofs', async () => {
    const forged = await asRuntimeRole(async () => {
      const forgedPayload = JSON.stringify([
        1, 'https://identity.example.test', 'synthetic-owner-subject', ids.businessB,
        ids.branchB1, 'customers.read', Date.now(), Date.now() + 30_000, 'forged',
      ])
      await client.query(`SELECT
        set_config('sultanix.context_key_id', $1, true),
        set_config('sultanix.context_payload', $2, true),
        set_config('sultanix.context_signature', $3, true)
      `, [signingKeyId, forgedPayload, '00'.repeat(32)])
      const contextUser = await client.query<{ user_id: string | null }>(
        'SELECT sultanix.current_user_id() AS user_id',
      )
      const result = await client.query<{ display_name: string }>('SELECT display_name FROM public.customers')
      return { userId: contextUser.rows[0]?.user_id, rows: result.rows }
    })
    expect(forged).toEqual({ userId: null, rows: [] })

    await expect(asRuntimeRole(() => client.query(
      `SELECT sultanix.authorize_tenant_context($1, $2, $3)`,
      [signingKeyId, JSON.stringify([1, 'https://identity.example.test', 'synthetic-owner-subject', ids.businessB, ids.branchB1, 'customers.read', Date.now(), Date.now() + 30_000, 'forged']), '00'.repeat(32)],
    ))).rejects.toThrow(/invalid tenant context proof/)
  })

  it('isolates cross-business reads and rejects cross-business writes despite valid signed context', async () => {
    const visibleNames = await asRuntimeRole(async () => {
      await authorize('synthetic-owner-subject', ids.businessA, ids.branchA1, 'customers.read')
      const result = await client.query<{ display_name: string }>(
        'SELECT display_name FROM public.customers ORDER BY display_name',
      )
      return result.rows.map((row) => row.display_name)
    })
    expect(visibleNames).toEqual(['A1 Synthetic Customer'])

    await expect(asRuntimeRole(async () => {
      await authorize('synthetic-owner-subject', ids.businessA, ids.branchA1, 'customers.write')
      await client.query(`INSERT INTO public.customers (business_id, branch_id, display_name)
        VALUES ('${ids.businessB}', '${ids.branchB1}', 'Cross-business write attempt')`)
    })).rejects.toThrow(/row-level security policy/i)

    await expect(client.query(`INSERT INTO public.customers (business_id, branch_id, display_name)
      VALUES ('${ids.businessA}', '${ids.branchB1}', 'Cross-business branch reference')`))
      .rejects.toThrow(/foreign key constraint/i)
  })

  it('enforces exact read/write permission separation for every data command', async () => {
    const readOnlyRows = await asRuntimeRole(async () => {
      await authorize('synthetic-owner-subject', ids.businessA, ids.branchA1, 'customers.read')
      const rows = await client.query<{ id: string }>('SELECT id FROM public.customers')
      return rows.rows
    })
    expect(readOnlyRows).toHaveLength(1)

    await expect(asRuntimeRole(async () => {
      await authorize('synthetic-owner-subject', ids.businessA, ids.branchA1, 'customers.read')
      await client.query(`INSERT INTO public.customers (business_id, branch_id, display_name)
        VALUES ('${ids.businessA}', '${ids.branchA1}', 'read cannot insert')`)
    })).rejects.toThrow(/row-level security policy/i)

    const updateCount = await asRuntimeRole(async () => {
      await authorize('synthetic-owner-subject', ids.businessA, ids.branchA1, 'customers.read')
      const result = await client.query(`UPDATE public.customers SET display_name = 'read cannot update'
        WHERE id = '${ids.customerA1}' RETURNING id`)
      return result.rows.length
    })
    const deleteCount = await asRuntimeRole(async () => {
      await authorize('synthetic-owner-subject', ids.businessA, ids.branchA1, 'customers.read')
      const result = await client.query(`DELETE FROM public.customers WHERE id = '${ids.customerA1}' RETURNING id`)
      return result.rows.length
    })
    expect(updateCount).toBe(0)
    expect(deleteCount).toBe(0)
    const unchanged = await client.query<{ display_name: string }>(
      `SELECT display_name FROM public.customers WHERE id = '${ids.customerA1}'`,
    )
    expect(unchanged.rows[0]?.display_name).toBe('A1 Synthetic Customer')

    const readFromWriteContext = await asRuntimeRole(async () => {
      await authorize('synthetic-owner-subject', ids.businessA, ids.branchA1, 'customers.write')
      const rows = await client.query<{ id: string }>('SELECT id FROM public.customers')
      return rows.rows
    })
    expect(readFromWriteContext).toEqual([])
  })

  it('validates active membership, explicit branch grants, effective custom roles and permissions', async () => {
    const branchOne = await asRuntimeRole(async () => {
      await authorize('synthetic-staff-subject', ids.businessA, ids.branchA1, 'customers.read')
      const result = await client.query<{ display_name: string }>('SELECT display_name FROM public.customers')
      return result.rows.map((row) => row.display_name)
    })
    expect(branchOne).toEqual(['A1 Synthetic Customer'])

    await expect(asRuntimeRole(() => authorize(
      'synthetic-staff-subject', ids.businessA, ids.branchA1, 'finance.read',
    ))).rejects.toThrow(/tenant permission denied/)
    await expect(asRuntimeRole(() => authorize(
      'synthetic-staff-subject', ids.businessB, ids.branchB1, 'customers.read',
    ))).rejects.toThrow(/tenant access denied/)

    const customBranch = await asRuntimeRole(async () => {
      await authorize('synthetic-staff-subject', ids.businessA, ids.branchA2, 'audit.read')
      const result = await client.query<{ id: string }>('SELECT id FROM public.audit_events')
      return result.rows
    })
    expect(customBranch).toEqual([])
  })

  it('blocks self-granted and out-of-ceiling permission delegation', async () => {
    await expect(asRuntimeRole(async () => {
      await authorize('synthetic-role-manager', ids.businessA, ids.branchA1, 'roles.manage')
      await client.query(`INSERT INTO public.role_permissions (business_id, role_id, permission_code)
        VALUES ('${ids.businessA}', '${ids.roleARoleManager}', 'finance.write')`)
    })).rejects.toThrow(/delegation ceiling/i)

    await expect(asRuntimeRole(async () => {
      await authorize('synthetic-role-manager', ids.businessA, ids.branchA1, 'roles.manage')
      await client.query(`INSERT INTO public.role_permissions (business_id, role_id, permission_code)
        VALUES ('${ids.businessA}', '${ids.roleACustom}', 'customers.read')`)
    })).rejects.toThrow(/delegation ceiling/i)

    await expect(asRuntimeRole(async () => {
      await authorize('synthetic-dual-manager', ids.businessA, ids.branchA1, 'roles.manage')
      await client.query(`INSERT INTO public.role_permissions (business_id, role_id, permission_code)
        VALUES ('${ids.businessA}', '${ids.roleAPrivilegedTarget}', 'finance.write')`)
    })).rejects.toThrow(/delegation ceiling/i)

    await expect(asRuntimeRole(async () => {
      await authorize('synthetic-role-manager', ids.businessA, ids.branchA1, 'roles.manage')
      await client.query(`UPDATE public.role_permissions SET permission_code = 'finance.write'
        WHERE business_id = '${ids.businessA}' AND role_id = '${ids.roleACustom}'
          AND permission_code = 'customers.read'`)
    })).rejects.toThrow(/delegation ceiling/i)
  })

  it('blocks business/branch self-promotion, protected Owner assignments, and indirect escalation', async () => {
    await expect(asRuntimeRole(async () => {
      await authorize('synthetic-membership-manager', ids.businessA, ids.branchA1, 'membership.manage')
      await client.query(`UPDATE public.business_memberships SET role_id = '${ids.roleAOwner}'
        WHERE id = '${ids.membershipManagerA}'`)
    })).rejects.toThrow(/promote their own business membership/i)

    await expect(asRuntimeRole(async () => {
      await authorize('synthetic-membership-manager', ids.businessA, ids.branchA1, 'membership.manage')
      await client.query(`UPDATE public.branch_memberships SET role_id = '${ids.roleAOwner}'
        WHERE business_id = '${ids.businessA}' AND branch_id = '${ids.branchA1}'
          AND membership_id = '${ids.membershipManagerA}'`)
    })).rejects.toThrow(/promote their own branch membership/i)

    await expect(asRuntimeRole(async () => {
      await authorize('synthetic-membership-manager', ids.businessA, ids.branchA1, 'membership.manage')
      await client.query(`UPDATE public.business_memberships SET role_id = '${ids.roleAOwner}'
        WHERE id = '${ids.membershipStaffA}'`)
    })).rejects.toThrow(/delegation ceiling/i)

    await expect(asRuntimeRole(async () => {
      await authorize('synthetic-dual-manager', ids.businessA, ids.branchA1, 'membership.manage')
      await client.query(`UPDATE public.business_memberships SET role_id = '${ids.roleAPrivilegedTarget}'
        WHERE id = '${ids.membershipStaffA}'`)
    })).rejects.toThrow(/delegation ceiling/i)
  })

  it('preserves owner-controlled delegation and protected Owner assignment', async () => {
    await asRuntimeRoleRollback(async () => {
      await authorize('synthetic-owner-subject', ids.businessA, ids.branchA1, 'roles.manage')
      await client.query(`INSERT INTO public.role_permissions (business_id, role_id, permission_code)
        VALUES ('${ids.businessA}', '${ids.roleACustom}', 'finance.write')`)
    })

    await asRuntimeRoleRollback(async () => {
      await authorize('synthetic-owner-subject', ids.businessA, ids.branchA1, 'membership.manage')
      await client.query(`UPDATE public.business_memberships SET role_id = '${ids.roleAOwner}'
        WHERE id = '${ids.membershipStaffA}'`)
    })
  })

  it('keeps transaction-local context isolated when the pooled connection is reused', async () => {
    const businessAVisible = await asRuntimeRole(async () => {
      await authorize('synthetic-owner-subject', ids.businessA, ids.branchA1, 'customers.read')
      const result = await client.query<{ display_name: string }>('SELECT display_name FROM public.customers')
      return result.rows.map((row) => row.display_name)
    })
    const noContextVisible = await asRuntimeRole(async () => {
      const result = await client.query<{ count: number }>('SELECT count(*)::int AS count FROM public.customers')
      return result.rows[0]?.count
    })
    const businessBVisible = await asRuntimeRole(async () => {
      await authorize('synthetic-owner-subject', ids.businessB, ids.branchB1, 'customers.read')
      const result = await client.query<{ display_name: string }>('SELECT display_name FROM public.customers')
      return result.rows.map((row) => row.display_name)
    })
    expect(businessAVisible).toEqual(['A1 Synthetic Customer'])
    expect(noContextVisible).toBe(0)
    expect(businessBVisible).toEqual(['B1 Synthetic Customer'])
  })

  it('separates audit reads from writes and preserves append-only records including TRUNCATE', async () => {
    await expect(asRuntimeRole(async () => {
      await authorize('synthetic-owner-subject', ids.businessA, ids.branchA1, 'audit.read')
      await client.query(`INSERT INTO public.audit_events (
        business_id, branch_id, actor_user_id, event_key, resource_type
      ) VALUES ('${ids.businessA}', '${ids.branchA1}', '${ids.userOwner}', 'test.read_insert', 'test')`)
    })).rejects.toThrow(/row-level security policy/i)

    const inserted = await asRuntimeRole(async () => {
      await authorize('synthetic-owner-subject', ids.businessA, ids.branchA1, 'customers.write')
      await client.query(`INSERT INTO public.audit_events (
        business_id, branch_id, actor_user_id, event_key, resource_type, event_data
      ) VALUES (
        '${ids.businessA}', '${ids.branchA1}', '${ids.userOwner}',
        'membership.role_changed', 'business_membership', '{"note":"synthetic-test"}'::jsonb
      )`)
    })
    const insertedRows = await client.query<{ id: string }>(
      "SELECT id FROM public.audit_events WHERE event_key = 'membership.role_changed'",
    )
    expect(insertedRows.rows).toHaveLength(1)
    const insertedId = insertedRows.rows[0]?.id

    const appMutationPrivileges = await client.query<{
      can_update: boolean
      can_delete: boolean
      can_truncate: boolean
    }>(`
      SELECT has_table_privilege('sultanix_app', 'public.audit_events', 'UPDATE') AS can_update,
             has_table_privilege('sultanix_app', 'public.audit_events', 'DELETE') AS can_delete,
             has_table_privilege('sultanix_app', 'public.audit_events', 'TRUNCATE') AS can_truncate
    `)
    expect(appMutationPrivileges.rows[0]).toEqual({
      can_update: false,
      can_delete: false,
      can_truncate: false,
    })
    await expect(asRuntimeRole(() => client.query(
      `UPDATE public.audit_events SET event_key = 'app-attempt-update' WHERE id = '${insertedId}'`,
    ))).rejects.toThrow(/permission denied/i)
    await expect(asRuntimeRole(() => client.query(
      `DELETE FROM public.audit_events WHERE id = '${insertedId}'`,
    ))).rejects.toThrow(/permission denied/i)
    await expect(asRuntimeRole(() => client.query('TRUNCATE public.audit_events')))
      .rejects.toThrow(/permission denied/i)

    const visible = await asRuntimeRole(async () => {
      await authorize('synthetic-owner-subject', ids.businessA, ids.branchA1, 'audit.read')
      const rows = await client.query<{ id: string }>('SELECT id FROM public.audit_events')
      return rows.rows.map((row) => row.id)
    })
    expect(visible).toEqual([insertedId])

    await expect(client.query(`UPDATE public.audit_events SET event_key = 'tampered' WHERE id = '${insertedId}'`))
      .rejects.toThrow(/audit events are append-only/)
    await expect(client.query(`DELETE FROM public.audit_events WHERE id = '${insertedId}'`))
      .rejects.toThrow(/audit events are append-only/)
    await expect(client.query('TRUNCATE public.audit_events')).rejects.toThrow(/audit events are append-only/)

    const truncatePrivilege = await client.query<{ allowed: boolean }>(
      "SELECT has_table_privilege('sultanix_app', 'public.audit_events', 'TRUNCATE') AS allowed",
    )
    expect(truncatePrivilege.rows[0]?.allowed).toBe(false)
  })

  it('prevents cross-business user references in employee and audit records', async () => {
    await expect(client.query(`INSERT INTO public.employees (business_id, branch_id, linked_user_id, display_name)
      VALUES ('${ids.businessA}', '${ids.branchA1}', '${ids.userUnassigned}', 'Invalid foreign employee')`))
      .rejects.toThrow(/foreign key constraint/i)
    await expect(client.query(`INSERT INTO public.audit_events (
      business_id, actor_user_id, event_key, resource_type
    ) VALUES ('${ids.businessA}', '${ids.userUnassigned}', 'invalid.actor', 'test')`))
      .rejects.toThrow(/foreign key constraint/i)
  })

  it('rejects runtime access to global identity tables and detects expired context proofs', async () => {
    const identityReadPrivilege = await client.query<{ allowed: boolean }>(
      "SELECT has_table_privilege('sultanix_app', 'public.user_identities', 'SELECT') AS allowed",
    )
    expect(identityReadPrivilege.rows[0]?.allowed).toBe(false)
    await expect(asRuntimeRole(() => client.query('SELECT count(*) FROM public.user_identities')))
      .rejects.toThrow(/permission denied/i)

    const stale = (() => {
      const payload = JSON.stringify([
        1, 'https://identity.example.test', 'synthetic-owner-subject', ids.businessA,
        ids.branchA1, 'customers.read', Date.now() - 60_000, Date.now() - 30_000, randomUUID(),
      ])
      return {
        keyId: signingKeyId,
        payload,
        signature: createHmac('sha256', signingKey).update(payload, 'utf8').digest('hex'),
      }
    })()
    await expect(asRuntimeRole(() => client.query(
      'SELECT sultanix.authorize_tenant_context($1, $2, $3)',
      [stale.keyId, stale.payload, stale.signature],
    ))).rejects.toThrow(/invalid tenant context proof/)
  })
})
