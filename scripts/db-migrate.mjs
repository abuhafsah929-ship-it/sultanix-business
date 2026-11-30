import { resolve } from 'node:path'
import postgres from 'postgres'
import { drizzle } from 'drizzle-orm/postgres-js'
import { migrate } from 'drizzle-orm/postgres-js/migrator'
import { verifyDrizzleKitCli } from './verify-drizzle-kit-cli.mjs'
import { MIGRATION_LOGIN_AUDIT_SQL } from './migration-login-audit.mjs'
import {
  assertMigrationLoginBoundary,
  assertMigrationMembershipGraph,
  assertMigratorRoleActive,
  assertProtectedGroupMemberships,
} from './migration-login-contract.mjs'

// The database privilege boundary is authoritative; this additionally ensures
// the documented npm workflow has not silently lost its installed CLI guard.
await verifyDrizzleKitCli()

const databaseUrl = process.env.MIGRATION_DATABASE_URL?.trim()
if (!databaseUrl) {
  throw new Error('MIGRATION_DATABASE_URL is required; runtime database URLs are never used for migrations.')
}

let migrationUrl
try {
  migrationUrl = new URL(databaseUrl)
} catch {
  throw new Error('MIGRATION_DATABASE_URL must be a valid PostgreSQL URL.')
}
if (!['postgres:', 'postgresql:'].includes(migrationUrl.protocol) || !migrationUrl.hostname || !migrationUrl.username) {
  throw new Error('MIGRATION_DATABASE_URL must identify a PostgreSQL migration login.')
}
for (const [name, value] of [
  ['DATABASE_URL', process.env.DATABASE_URL],
  ['BETTER_AUTH_DATABASE_URL', process.env.BETTER_AUTH_DATABASE_URL],
]) {
  if (!value) continue
  let runtimeUrl
  try {
    runtimeUrl = new URL(value)
  } catch {
    continue // Runtime configuration has its own startup validation.
  }
  if (runtimeUrl.username === migrationUrl.username) {
    throw new Error(`MIGRATION_DATABASE_URL must use a distinct login from ${name}.`)
  }
}

const client = postgres(databaseUrl, {
  max: 1,
  idle_timeout: 20,
  connect_timeout: 10,
  prepare: false,
})

try {
  const login = await client`
    SELECT session_user::text AS login,
      rolcanlogin, rolsuper, rolbypassrls, rolinherit,
      rolcreaterole, rolcreatedb, rolreplication,
      current_setting('server_version_num')::integer AS server_version_num,
      pg_catalog.pg_has_role(session_user, 'sultanix_migrator', 'MEMBER') AS can_migrate,
      pg_catalog.pg_has_role('sultanix_migrator', 'sultanix_context_owner', 'MEMBER') AS migrator_can_transfer_functions,
      pg_catalog.pg_has_role(session_user, 'sultanix_app', 'MEMBER') AS is_tenant_runtime,
      pg_catalog.pg_has_role(session_user, 'sultanix_auth_app', 'MEMBER') AS is_auth_runtime
    FROM pg_catalog.pg_roles
    WHERE rolname = session_user
  `
  const identity = login[0]
  if (!identity || !identity.rolcanlogin || identity.rolsuper || identity.rolbypassrls
    || identity.rolinherit || identity.rolcreaterole || identity.rolcreatedb || identity.rolreplication
    || !identity.can_migrate || !identity.migrator_can_transfer_functions
    || identity.is_tenant_runtime || identity.is_auth_runtime) {
    throw new Error('Migration LOGIN must be NOINHERIT, restricted, non-runtime, authorized for sultanix_migrator, and sultanix_migrator must be a context-owner member.')
  }
  const protectedRoles = await client`
    SELECT rolname, rolcanlogin, rolsuper, rolbypassrls, rolcreaterole, rolcreatedb, rolreplication, rolinherit
    FROM pg_catalog.pg_roles
    WHERE rolname IN ('sultanix_app', 'sultanix_auth_app', 'sultanix_context_owner', 'sultanix_migrator')
  `
  if (protectedRoles.length !== 4 || protectedRoles.some((role) =>
    role.rolcanlogin || role.rolsuper || role.rolbypassrls || role.rolcreaterole
      || role.rolcreatedb || role.rolreplication
      || (['sultanix_context_owner', 'sultanix_migrator'].includes(role.rolname) && role.rolinherit))) {
    throw new Error('Protected application, auth, context-owner, and migrator roles must be NOLOGIN/NOSUPERUSER/NOBYPASSRLS/NOCREATEROLE/NOCREATEDB/NOREPLICATION; owner and migrator must also be NOINHERIT.')
  }

  const membershipOptionColumns = identity.server_version_num >= 160000
    ? 'm.admin_option, m.inherit_option, m.set_option'
    : 'm.admin_option, NULL::boolean AS inherit_option, NULL::boolean AS set_option'
  const provisionedMemberships = await client.unsafe(`
    SELECT member.rolname AS member_role, granted.rolname AS granted_role,
      member.rolinherit AS member_rolinherit, member.rolcanlogin AS member_rolcanlogin,
      member.rolsuper AS member_rolsuper, member.rolbypassrls AS member_rolbypassrls,
      member.rolcreaterole AS member_rolcreaterole, member.rolcreatedb AS member_rolcreatedb,
      member.rolreplication AS member_rolreplication,
      ${membershipOptionColumns}
    FROM pg_catalog.pg_auth_members m
    JOIN pg_catalog.pg_roles member ON member.oid = m.member
    JOIN pg_catalog.pg_roles granted ON granted.oid = m.roleid
    WHERE member.rolname IN (session_user::text, 'sultanix_migrator', 'sultanix_context_owner')
      OR granted.rolname IN ('sultanix_app', 'sultanix_auth_app', 'sultanix_context_owner', 'sultanix_migrator')
  `)
  assertMigrationMembershipGraph(provisionedMemberships, identity.login, identity.server_version_num)
  assertProtectedGroupMemberships(provisionedMemberships, identity.login, identity.server_version_num)

  // Inspect the authenticated LOGIN before any SET ROLE. Effective checks and
  // ACL-expansion checks are both made here; migrator-only rights are verified
  // separately after the explicit role switch below.
  const [loginBoundary] = await client.unsafe(MIGRATION_LOGIN_AUDIT_SQL)
  assertMigrationLoginBoundary(loginBoundary)

  // Ownership transfer runs as sultanix_migrator, so test the actual
  // migrator -> context-owner SET ROLE edge, not sibling memberships of LOGIN.
  await client.unsafe('SET ROLE sultanix_migrator')
  const activeRole = await client`
    SELECT current_user::text AS active_role,
      has_database_privilege(current_user, current_database(), 'CREATE') AS database_create,
      has_schema_privilege(current_user, 'public', 'CREATE') AS public_schema_create
  `
  assertMigratorRoleActive(activeRole[0])
  await client.unsafe('SET ROLE sultanix_context_owner')
  const contextOwnerRole = await client`SELECT current_user::text AS role`
  if (contextOwnerRole[0]?.role !== 'sultanix_context_owner') {
    throw new Error('sultanix_migrator cannot SET ROLE sultanix_context_owner; no migration was run.')
  }
  await client.unsafe('RESET ROLE')
  await client.unsafe('SET ROLE sultanix_migrator')
  const migrationRole = await client`SELECT current_user::text AS role`
  if (migrationRole[0]?.role !== 'sultanix_migrator') {
    throw new Error('Unable to reactivate sultanix_migrator; no migration was run.')
  }

  const db = drizzle(client)
  await migrate(db, { migrationsFolder: resolve(process.cwd(), 'drizzle') })

  // Migration 0004 performs auth ownership, RLS, and policy postconditions in
  // Drizzle's migration transaction; a failed assertion rolls back that transaction.
  console.info('Migrations and in-transaction auth ownership/RLS postconditions applied under sultanix_migrator.')
} finally {
  await client.end({ timeout: 5 })
}
