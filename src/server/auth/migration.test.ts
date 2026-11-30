import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { PGlite } from '@electric-sql/pglite'
import { describe, expect, it } from 'vitest'

const foundationMigration = readFileSync(resolve(process.cwd(), 'drizzle/0000_tenant-foundation.sql'), 'utf8')
const migration = readFileSync(resolve(process.cwd(), 'drizzle/0004_auth-isolated-storage.sql'), 'utf8')
const tenantMigration = readFileSync(resolve(process.cwd(), 'drizzle/0001_signed-context-and-operation-policies.sql'), 'utf8')
const migration2 = readFileSync(resolve(process.cwd(), 'drizzle/0002_membership-scoped-user-links.sql'), 'utf8')
const migration3 = readFileSync(resolve(process.cwd(), 'drizzle/0003_restrict-global-identity-tables.sql'), 'utf8')
const migrationRunner = readFileSync(resolve(process.cwd(), 'scripts/db-migrate.mjs'), 'utf8')
const migrationLoginAudit = readFileSync(resolve(process.cwd(), 'scripts/migration-login-audit.mjs'), 'utf8')
const verifier = readFileSync(resolve(process.cwd(), 'scripts/verify-auth-runtime-role.mjs'), 'utf8')
const migrationDocs = readFileSync(resolve(process.cwd(), 'src/server/README.md'), 'utf8')

describe('Better Auth migration guardrails', () => {
  it('requires the migration role before creating auth objects and fixes object ownership', () => {
    expect(migration.indexOf("current_user <> 'sultanix_migrator'")).toBeGreaterThanOrEqual(0)
    expect(migration.indexOf("current_user <> 'sultanix_migrator'")).toBeLessThan(migration.indexOf('CREATE SCHEMA "auth"'))
    expect(migration).toMatch(/ALTER SCHEMA auth OWNER TO sultanix_migrator/)
    for (const table of ['user', 'account', 'session', 'verification', 'rateLimit']) {
      expect(migration).toMatch(new RegExp(`ALTER TABLE auth\\.(?:"${table}"|${table}) OWNER TO sultanix_migrator`))
    }
  })

  it('guards all five numbered SQL migrations before their first DDL statement', () => {
    for (const sql of [foundationMigration, tenantMigration, migration2, migration3, migration]) {
      const guard = sql.indexOf("current_user <> 'sultanix_migrator'")
      expect(guard).toBeGreaterThanOrEqual(0)
      const firstDdl = sql.search(/(?:CREATE\s+(?:EXTENSION|SCHEMA|TYPE|TABLE|FUNCTION|TRIGGER|INDEX|SEQUENCE|VIEW|DOMAIN)|ALTER\s+(?:TABLE|SCHEMA|TYPE|FUNCTION|SEQUENCE|VIEW)|DROP\s+(?:TABLE|SCHEMA|TYPE|FUNCTION|SEQUENCE|VIEW))/i)
      expect(firstDdl, 'a DDL statement must exist').toBeGreaterThanOrEqual(0)
      expect(firstDdl, 'the principal guard must precede every DDL statement').toBeGreaterThan(guard)
    }
  })

  it('PGlite single-batch simulation rejects migration 0000 under a different role before creating objects', async () => {
    const isolated = new PGlite()
    try {
      await isolated.exec('CREATE ROLE sultanix_unapproved_migration NOLOGIN;')
      await isolated.exec('SET ROLE sultanix_unapproved_migration;')
      await expect(isolated.exec(foundationMigration)).rejects.toThrow(/Apply migrations only after SET ROLE sultanix_migrator/)
      await isolated.exec('RESET ROLE;')
      const objects = await isolated.query<{ enum_type: string | null; audit_table: string | null }>(`
        SELECT to_regtype('public.branch_status')::text AS enum_type,
          to_regclass('public.audit_events')::text AS audit_table
      `)
      expect(objects.rows[0]).toEqual({ enum_type: null, audit_table: null })
    } finally {
      await isolated.close()
    }
  })

  it('documents the approved runner-only migration contract and psql error-stop requirement', () => {
    expect(migrationDocs).toContain('Numbered SQL migration files are **not supported for direct execution**')
    expect(migrationDocs).toContain('Use only `npm run db:migrate`')
    expect(migrationDocs).toContain('psql -X -v ON_ERROR_STOP=1 -1')
  })

  it('requires the migrator-to-context-owner membership used by 0001 function transfers', () => {
    expect(tenantMigration).toMatch(/pg_has_role\('sultanix_migrator', 'sultanix_context_owner', 'MEMBER'\)/i)
    expect(tenantMigration).toMatch(/ALTER FUNCTION sultanix\.verify_context_proof\([\s\S]*?OWNER TO sultanix_context_owner/i)
    expect(tenantMigration).toMatch(/REVOKE CREATE ON SCHEMA sultanix FROM sultanix_context_owner/i)
  })

  it('checks the exact NOINHERIT membership chain and SET ROLE sequence before migration', () => {
    expect(migrationRunner).toMatch(/rolinherit/)
    expect(migrationRunner).toContain('assertMigrationMembershipGraph(provisionedMemberships, identity.login, identity.server_version_num)')
    expect(migrationRunner).toContain('m.inherit_option, m.set_option')
    expect(migrationRunner).toContain('assertMigrationLoginBoundary(loginBoundary)')
    expect(migrationLoginAudit).toContain("has_database_privilege(r.oid, d.oid, 'CREATE')")
    expect(migrationLoginAudit).toContain('n.nspowner = r.oid')
    const loginBoundaryCheck = migrationRunner.indexOf('assertMigrationLoginBoundary(loginBoundary)')
    const setMigrator = migrationRunner.indexOf("SET ROLE sultanix_migrator")
    const setOwner = migrationRunner.indexOf("SET ROLE sultanix_context_owner")
    const restoreMigrator = migrationRunner.indexOf("SET ROLE sultanix_migrator", setOwner)
    const migrationCall = migrationRunner.indexOf('await migrate(db,')
    expect(setMigrator).toBeGreaterThan(loginBoundaryCheck)
    expect(setOwner).toBeGreaterThan(setMigrator)
    expect(restoreMigrator).toBeGreaterThan(setOwner)
    expect(migrationCall).toBeGreaterThan(restoreMigrator)
  })

  it('uses the actual runtime URLs and fails closed on complete catalog contract checks', () => {
    expect(verifier).toContain('connect(env.auth)')
    expect(verifier).toContain('connect(env.tenant)')
    expect(verifier).toContain('session_user::text AS login')
    expect(verifier).toContain('membershipsFor(authSession.login)')
    expect(verifier).toContain('m.admin_option')
    expect(verifier).toContain('assertTenantRuntimeCatalog')
    expect(verifier).toContain('assertRestrictedRoleAttributes(contextOwnerGroup')
    expect(verifier).toContain('assertAuthRelationInventory(authRelations)')
    expect(verifier).toContain('assertAuthPolicies(authPolicies)')
    expect(verifier).toContain('assertAclEntries(authSchemaAcl')
    expect(verifier).toContain('assertAclEntries(authTableAcls')
    expect(verifier).toContain('finally {')
  })

  it('revokes unsafe global table defaults before granting auth-only future DML', () => {
    expect(migration).toMatch(/ALTER DEFAULT PRIVILEGES FOR ROLE sultanix_migrator\s+REVOKE ALL ON TABLES FROM PUBLIC, sultanix_auth_app, sultanix_app, sultanix_context_owner/i)
    expect(migration).toMatch(/ALTER DEFAULT PRIVILEGES FOR ROLE sultanix_migrator IN SCHEMA auth\s+GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO sultanix_auth_app/i)
  })

  it('revokes PUBLIC EXECUTE globally and in future auth-schema function defaults', () => {
    expect(migration).toMatch(
      /ALTER DEFAULT PRIVILEGES FOR ROLE sultanix_migrator\s+REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC/i,
    )
    expect(migration).toMatch(
      /ALTER DEFAULT PRIVILEGES FOR ROLE sultanix_migrator IN SCHEMA auth\s+REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC/i,
    )
  })

  it('checks exact auth catalog inventory, ACLs, defaults, RLS, and policy mappings in the migration transaction', () => {
    expect(migration).toContain('DO $auth_postcondition$')
    expect(migration).toContain("auth_owner IS DISTINCT FROM 'sultanix_migrator'")
    expect(migration).toContain('expected_tables text[] := ARRAY[')
    for (const table of ['account', 'rateLimit', 'session', 'user', 'verification']) {
      expect(migration).toContain(`'${table}'`)
    }
    expect(migration).toContain("'auth_rate_limit_key_uidx|rateLimit'")
    expect(migration).toContain('schema_acl_entries IS DISTINCT FROM ARRAY[\'sultanix_migrator|sultanix_auth_app|USAGE|false\']::text[]')
    expect(migration).toContain('global_table_defaults <> ARRAY[]::text[]')
    expect(migration).toContain('global_function_defaults <> ARRAY[]::text[]')
    expect(migration).toContain('actual_policies IS DISTINCT FROM expected_policies')
    expect(migration).not.toContain('owned_table_count <> 5')
    expect(migration).not.toContain('valid_policy_count <> 5')
    expect(migrationRunner).not.toContain('const ownership = await client')
  })
})
