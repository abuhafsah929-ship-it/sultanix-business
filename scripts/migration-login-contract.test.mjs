import { describe, expect, it } from 'vitest'
import {
  assertMigrationLoginBoundary,
  assertMigrationMembershipGraph,
  assertMigratorRoleActive,
  assertProtectedGroupMemberships,
} from './migration-login-contract.mjs'

const safeLogin = {
  login: 'synthetic_migration_login',
  active_role: 'synthetic_migration_login',
  owns_database: false,
  database_create: false,
  database_direct_create: false,
  database_acl: ['PUBLIC:CONNECT:false', 'PUBLIC:TEMPORARY:false'],
  owned_schemas: [],
  schemas_with_create: [],
  schemas_with_usage: ['public'],
  direct_schema_create: [],
  direct_schema_privileges: ['public:PUBLIC:USAGE'],
  owned_objects: [],
  objects_with_relation_privileges: [],
  direct_relation_acl: [],
  sequences_with_privileges: [],
  direct_sequence_acl: [],
  direct_function_acl: [],
  security_definer_functions_with_execute: [],
  dangerous_grant_options: [],
  objects_with_ddl_privileges: [],
  can_assume_migrator: true,
}

const protectedMemberships = [
  { member_role: 'synthetic_tenant_login', granted_role: 'sultanix_app', member_rolinherit: true, member_rolcanlogin: true, member_rolsuper: false, member_rolbypassrls: false, member_rolcreaterole: false, member_rolcreatedb: false, member_rolreplication: false, admin_option: false, inherit_option: true, set_option: false },
  { member_role: 'synthetic_auth_login', granted_role: 'sultanix_auth_app', member_rolinherit: true, member_rolcanlogin: true, member_rolsuper: false, member_rolbypassrls: false, member_rolcreaterole: false, member_rolcreatedb: false, member_rolreplication: false, admin_option: false, inherit_option: true, set_option: false },
  { member_role: 'sultanix_migrator', granted_role: 'sultanix_context_owner', member_rolinherit: false, member_rolcanlogin: false, member_rolsuper: false, member_rolbypassrls: false, member_rolcreaterole: false, member_rolcreatedb: false, member_rolreplication: false, admin_option: false, inherit_option: false, set_option: true },
  { member_role: 'synthetic_migration_login', granted_role: 'sultanix_migrator', member_rolinherit: false, member_rolcanlogin: true, member_rolsuper: false, member_rolbypassrls: false, member_rolcreaterole: false, member_rolcreatedb: false, member_rolreplication: false, admin_option: false, inherit_option: false, set_option: true },
]

describe('migration LOGIN direct-privilege boundary', () => {
  it('requires exactly the LOGIN to migrator to context-owner chain', () => {
    const edges = [
      { member_role: 'synthetic_migration_login', granted_role: 'sultanix_migrator' },
      { member_role: 'sultanix_migrator', granted_role: 'sultanix_context_owner' },
    ]
    expect(() => assertMigrationMembershipGraph(edges, 'synthetic_migration_login', 150000)).not.toThrow()
    expect(() => assertMigrationMembershipGraph([...edges, {
      member_role: 'synthetic_migration_login', granted_role: 'sultanix_app',
    }], 'synthetic_migration_login', 150000)).toThrow(/exactly LOGIN/)
  })

  it('requires SET without INHERIT on each PostgreSQL 16+ membership edge', () => {
    const edges = [
      { member_role: 'synthetic_migration_login', granted_role: 'sultanix_migrator', admin_option: false, inherit_option: false, set_option: true },
      { member_role: 'sultanix_migrator', granted_role: 'sultanix_context_owner', admin_option: false, inherit_option: false, set_option: true },
    ]
    expect(() => assertMigrationMembershipGraph(edges, 'synthetic_migration_login', 160000)).not.toThrow()
    expect(() => assertMigrationMembershipGraph(edges.map((edge) => ({ ...edge, inherit_option: true })), 'synthetic_migration_login', 160000))
      .toThrow(/SET-eligible and NOINHERIT/)
    expect(() => assertMigrationMembershipGraph(edges.map((edge) => ({ ...edge, set_option: false })), 'synthetic_migration_login', 160000))
      .toThrow(/SET-eligible and NOINHERIT/)
    expect(() => assertMigrationMembershipGraph(edges.map((edge) => ({ ...edge, admin_option: true })), 'synthetic_migration_login', 160000))
      .toThrow(/ADMIN OPTION/)
  })

  it('requires exact incoming members and safe options for all privileged groups', () => {
    expect(() => assertProtectedGroupMemberships(protectedMemberships, 'synthetic_migration_login', 160000)).not.toThrow()
    expect(() => assertProtectedGroupMemberships([...protectedMemberships, {
      ...protectedMemberships[0], member_role: 'synthetic_extra_login',
    }], 'synthetic_migration_login', 160000)).toThrow(/exactly one restricted LOGIN member/)
    expect(() => assertProtectedGroupMemberships(protectedMemberships.map((edge) =>
      edge.granted_role === 'sultanix_context_owner' ? { ...edge, set_option: false } : edge),
    'synthetic_migration_login', 160000)).toThrow(/unsafe INHERIT or SET/)
    expect(() => assertProtectedGroupMemberships(protectedMemberships.map((edge) =>
      edge.granted_role === 'sultanix_app' ? { ...edge, admin_option: true } : edge),
    'synthetic_migration_login', 160000)).toThrow(/approved incoming member/)
    expect(() => assertProtectedGroupMemberships(protectedMemberships, 'synthetic_migration_login', 150000)).not.toThrow()
  })

  it('accepts the restricted LOGIN while preserving its SET-eligible migrator path', () => {
    expect(() => assertMigrationLoginBoundary(safeLogin)).not.toThrow()
  })

  it.each([
    ['database ownership', { owns_database: true }],
    ['direct database CREATE privilege', { database_create: true }],
    ['direct database ACL grant', { database_direct_create: true }],
    ['database LOGIN CONNECT grant', { database_acl: ['synthetic_migration_login:CONNECT:false'] }],
    ['database CONNECT grant option', { database_acl: ['PUBLIC:CONNECT:true'] }],
    ['unexpected database TEMP grant option', { database_acl: ['PUBLIC:TEMPORARY:true'] }],
    ['target schema ownership', { owned_schemas: ['public'] }],
    ['effective schema CREATE privilege', { schemas_with_create: ['public'] }],
    ['direct/PUBLIC schema CREATE grant', { direct_schema_create: ['public'] }],
    ['direct LOGIN schema USAGE grant', { direct_schema_privileges: ['auth:synthetic_migration_login:USAGE'] }],
    ['protected object ownership', { owned_objects: ['public.users'] }],
    ['protected relation ACL', { objects_with_relation_privileges: ['public.users:UPDATE'] }],
    ['direct protected relation ACL', { direct_relation_acl: ['public.users:UPDATE'] }],
    ['protected sequence ACL', { sequences_with_privileges: ['public.users_id_seq'] }],
    ['direct protected sequence ACL', { direct_sequence_acl: ['public.users_id_seq:USAGE'] }],
    ['direct protected function ACL', { direct_function_acl: ['sultanix.context_valid():EXECUTE'] }],
    ['SECURITY DEFINER execution', { security_definer_functions_with_execute: ['sultanix.unsafe()'] }],
    ['dangerous grant option', { dangerous_grant_options: ['public.users:UPDATE'] }],
    ['protected relation DDL grant', { objects_with_ddl_privileges: ['public.users:TRIGGER'] }],
  ])('rejects %s even when the LOGIN can otherwise SET ROLE to the migrator', (_label, change) => {
    expect(() => assertMigrationLoginBoundary({ ...safeLogin, ...change, can_assume_migrator: true }))
      .toThrow(/no direct DDL authority/)
  })

  it('fails closed when catalog privilege arrays are missing', () => {
    const incomplete = { ...safeLogin }
    delete incomplete.dangerous_grant_options
    expect(() => assertMigrationLoginBoundary(incomplete)).toThrow(/audit result is incomplete/)
  })

  it('rejects an initial SET ROLE rather than conflating LOGIN and migrator privileges', () => {
    expect(() => assertMigrationLoginBoundary({ ...safeLogin, active_role: 'sultanix_migrator' }))
      .toThrow(/actual LOGIN/)
  })

  it('requires migration DDL privileges only after the approved role switch', () => {
    expect(() => assertMigratorRoleActive({
      active_role: 'sultanix_migrator',
      database_create: true,
      public_schema_create: true,
    })).not.toThrow()
    expect(() => assertMigratorRoleActive({
      active_role: 'synthetic_migration_login',
      database_create: true,
      public_schema_create: true,
    })).toThrow(/must be active/)
  })
})
