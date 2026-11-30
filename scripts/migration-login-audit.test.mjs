import { PGlite } from '@electric-sql/pglite'
import { describe, expect, it } from 'vitest'
import { MIGRATION_LOGIN_AUDIT_SQL } from './migration-login-audit.mjs'
import { assertMigrationLoginBoundary } from './migration-login-contract.mjs'

async function createRoleFixture() {
  const db = new PGlite()
  await db.exec(`
    CREATE ROLE sultanix_migrator NOLOGIN NOINHERIT;
    CREATE ROLE sultanix_context_owner NOLOGIN NOINHERIT;
    CREATE ROLE synthetic_migration_login LOGIN NOINHERIT;
    GRANT sultanix_migrator TO synthetic_migration_login WITH INHERIT FALSE, SET TRUE;
    GRANT sultanix_context_owner TO sultanix_migrator WITH INHERIT FALSE, SET TRUE;
    GRANT CREATE ON DATABASE postgres TO sultanix_migrator;
    GRANT CREATE ON SCHEMA public TO sultanix_migrator;
  `)
  return db
}

async function auditAsLogin(db) {
  await db.exec('SET SESSION AUTHORIZATION synthetic_migration_login;')
  const result = await db.query(MIGRATION_LOGIN_AUDIT_SQL)
  return result.rows[0]
}

describe('synthetic PostgreSQL migration LOGIN catalog audit', () => {
  it('keeps migrator-only database/schema DDL separate from a SET-capable LOGIN', async () => {
    const db = await createRoleFixture()
    try {
      await db.exec('SET SESSION AUTHORIZATION synthetic_migration_login; SET ROLE sultanix_migrator;')
      const role = await db.query('SELECT current_user::text AS role')
      expect(role.rows[0]?.role).toBe('sultanix_migrator')
      await db.exec('RESET ROLE;')
      const snapshot = await db.query(MIGRATION_LOGIN_AUDIT_SQL)
      expect(() => assertMigrationLoginBoundary(snapshot.rows[0])).not.toThrow()
    } finally {
      await db.close()
    }
  })

  it.each([
    ['database ownership', async (db) => db.exec('ALTER DATABASE postgres OWNER TO synthetic_migration_login;')],
    ['database CREATE grant', async (db) => db.exec('GRANT CREATE ON DATABASE postgres TO synthetic_migration_login;')],
    ['target-schema CREATE grant', async (db) => db.exec('GRANT CREATE ON SCHEMA public TO synthetic_migration_login;')],
    ['target-schema ownership', async (db) => db.exec('ALTER SCHEMA public OWNER TO synthetic_migration_login;')],
    ['protected table ownership', async (db) => db.exec(`CREATE TABLE public.login_owned(id integer); ALTER TABLE public.login_owned OWNER TO synthetic_migration_login;`)],
    ['protected sequence ownership', async (db) => db.exec(`CREATE SEQUENCE public.login_owned_seq; ALTER SEQUENCE public.login_owned_seq OWNER TO synthetic_migration_login;`)],
    ['protected relation SELECT privilege', async (db) => db.exec('CREATE TABLE public.login_select_target(id integer); GRANT SELECT ON public.login_select_target TO synthetic_migration_login;')],
    ['protected sequence USAGE privilege', async (db) => db.exec('CREATE SEQUENCE public.login_sequence; GRANT USAGE ON SEQUENCE public.login_sequence TO synthetic_migration_login;')],
    ['protected SECURITY DEFINER function EXECUTE privilege', async (db) => db.exec(`CREATE FUNCTION public.login_definer() RETURNS integer LANGUAGE sql SECURITY DEFINER AS 'SELECT 1'; GRANT EXECUTE ON FUNCTION public.login_definer() TO synthetic_migration_login;`)],
    ['protected function EXECUTE grant option', async (db) => db.exec(`CREATE FUNCTION public.login_invoker() RETURNS integer LANGUAGE sql AS 'SELECT 1'; GRANT EXECUTE ON FUNCTION public.login_invoker() TO synthetic_migration_login WITH GRANT OPTION;`)],
    ['protected-table TRIGGER privilege', async (db) => db.exec('CREATE TABLE public.trigger_target(id integer); GRANT TRIGGER ON public.trigger_target TO synthetic_migration_login;')],
  ])('rejects %s before SET ROLE even when LOGIN is a migrator member', async (_label, grantUnsafePrivilege) => {
    const db = await createRoleFixture()
    try {
      await grantUnsafePrivilege(db)
      const snapshot = await auditAsLogin(db)
      expect(snapshot.login).toBe('synthetic_migration_login')
      expect(snapshot.active_role).toBe('synthetic_migration_login')
      expect(() => assertMigrationLoginBoundary(snapshot)).toThrow(/no direct DDL authority/)
    } finally {
      await db.close()
    }
  })
})
