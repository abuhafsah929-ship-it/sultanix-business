import { describe, expect, it } from 'vitest'
import { createDiagnostics, DIAGNOSTIC_ASSERTION, DIAGNOSTIC_PHASE } from './stage-4-2a-diagnostics.mjs'
import {
  AUTH_EXPLICIT_INDEXES,
  AUTH_POLICIES,
  AUTH_TABLES,
  assertAclEntries,
  assertAuthPolicies,
  assertAuthRelationInventory,
  assertAuthTypeInventory,
  assertIncomingRoleMemberships,
  assertMigrationLoginMembershipPaths,
  assertNoUnexpectedAuthObjects,
  assertNoRoleMembershipPaths,
  assertRestrictedRoleAttributes,
  assertRuntimeMembershipPath,
  assertTenantRuntimeCatalog,
  assertTenantSecurityDefinerOwnership,
  TENANT_SECURITY_DEFINER_OWNERS,
} from './auth-catalog-contract.mjs'

const expectedRelations = [
  ...AUTH_TABLES.map((relname) => ({ relname, relkind: 'r', owner: 'sultanix_migrator' })),
  ...AUTH_TABLES.map((parent_name) => ({
    relname: `${parent_name}_pkey`, relkind: 'i', owner: 'sultanix_migrator',
    is_primary: true, is_unique: true, is_valid: true, is_ready: true, parent_name,
  })),
  ...AUTH_EXPLICIT_INDEXES.map((index) => ({
    relname: index.name, relkind: 'i', owner: 'sultanix_migrator',
    is_primary: false, is_unique: index.unique, is_valid: true, is_ready: true, parent_name: index.table,
  })),
]
const expectedTypes = AUTH_TABLES.flatMap((typname) => [
  { typname, kind: 'table_row' },
  { typname: `_${typname}`, kind: 'table_array' },
])
const expectedPolicies = AUTH_POLICIES.map((policy) => ({
  tablename: policy.table,
  policyname: policy.name,
  permissive: 'PERMISSIVE',
  roles: policy.roles,
  cmd: policy.command,
  qual: 'true',
  with_check: 'true',
}))

describe('auth PostgreSQL catalog contract helpers', () => {
  it('accepts exactly the expected auth tables and indexes', () => {
    expect(() => assertAuthRelationInventory(expectedRelations)).not.toThrow()
  })

  it.each([
    { relname: 'unexpected_view', relkind: 'v', owner: 'sultanix_migrator' },
    { relname: 'unexpected_materialized_view', relkind: 'm', owner: 'sultanix_migrator' },
    { relname: 'unexpected_sequence', relkind: 'S', owner: 'sultanix_migrator' },
    { relname: 'unexpected_foreign_table', relkind: 'f', owner: 'sultanix_migrator' },
    { relname: 'unexpected_partitioned_table', relkind: 'p', owner: 'sultanix_migrator' },
    { relname: 'unexpected_composite_relation', relkind: 'c', owner: 'sultanix_migrator' },
    { relname: 'unexpected_index', relkind: 'i', owner: 'sultanix_migrator', is_primary: false, parent_name: 'user' },
  ])('rejects unexpected auth relation $relname', (unexpected) => {
    expect(() => assertAuthRelationInventory([...expectedRelations, unexpected])).toThrow(/Auth schema|Unexpected auth relation/)
  })

  it('rejects missing tables, unexpected owners, and malformed indexes', () => {
    expect(() => assertAuthRelationInventory(expectedRelations.slice(1))).toThrow(/exactly the five/)
    expect(() => assertAuthRelationInventory(expectedRelations.map((row) =>
      row.relname === 'user' ? { ...row, owner: 'sultanix_auth_app' } : row,
    ))).toThrow(/exactly the five/)
    expect(() => assertAuthRelationInventory(expectedRelations.map((row) =>
      row.relname === 'auth_user_email_uidx' ? { ...row, is_unique: false } : row,
    ))).toThrow(/indexes/)
  })

  it('allows only implicit table-row and array types', () => {
    expect(() => assertAuthTypeInventory(expectedTypes)).not.toThrow()
    expect(() => assertAuthTypeInventory([...expectedTypes, { typname: 'unexpected_enum', kind: 'unexpected' }])).toThrow(/Unexpected auth type/)
    expect(() => assertAuthTypeInventory(expectedTypes.slice(1))).toThrow(/Unexpected auth type/)
  })

  it('requires exactly the five permissive service policies with true predicates', () => {
    expect(() => assertAuthPolicies(expectedPolicies)).not.toThrow()
    expect(() => assertAuthPolicies([...expectedPolicies, { ...expectedPolicies[0], policyname: 'extra_policy' }])).toThrow(/do not exactly match/)
    expect(() => assertAuthPolicies(expectedPolicies.map((row) =>
      row.tablename === 'user' ? { ...row, roles: ['PUBLIC'] } : row,
    ))).toThrow(/do not exactly match/)
    expect(() => assertAuthPolicies(expectedPolicies.map((row) =>
      row.tablename === 'user' ? { ...row, qual: 'false' } : row,
    ))).toThrow(/do not exactly match/)
    expect(() => assertAuthPolicies(expectedPolicies.map((row) =>
      row.tablename === 'user' ? { ...row, cmd: 'SELECT' } : row,
    ))).toThrow(/do not exactly match/)
  })

  it('rejects non-owner ACL additions and accepts only the exact migration grants', () => {
    const expected = [
      { grantor: 'sultanix_migrator', grantee: 'sultanix_auth_app', privilege_type: 'USAGE', is_grantable: false },
    ]
    expect(() => assertAclEntries(expected, expected, 'auth schema')).not.toThrow()
    expect(() => assertAclEntries([...expected, {
      grantor: 'sultanix_migrator', grantee: 'PUBLIC', privilege_type: 'CREATE', is_grantable: false,
    }], expected, 'auth schema')).toThrow(/ACL entries are unexpected/)
    expect(() => assertNoUnexpectedAuthObjects([{ object_name: 'unexpected_fn' }], 'function')).toThrow(/unexpected_fn/)
  })

  it.each([
    ['LOGIN', { rolcanlogin: true }],
    ['SUPERUSER', { rolsuper: true }],
    ['BYPASSRLS', { rolbypassrls: true }],
    ['CREATEROLE', { rolcreaterole: true }],
    ['CREATEDB', { rolcreatedb: true }],
    ['REPLICATION', { rolreplication: true }],
  ])('rejects protected group with %s', (_label, changed) => {
    const safe = {
      rolcanlogin: false, rolsuper: false, rolbypassrls: false,
      rolcreaterole: false, rolcreatedb: false, rolreplication: false, rolinherit: false,
    }
    expect(() => assertRestrictedRoleAttributes({ ...safe, ...changed }, 'synthetic protected role'))
      .toThrow(/unsafe/)
  })

  it('rejects unsafe context-owner inheritance and invalid runtime membership paths', () => {
    const safeRole = {
      rolcanlogin: false, rolsuper: false, rolbypassrls: false,
      rolcreaterole: false, rolcreatedb: false, rolreplication: false, rolinherit: false,
    }
    expect(() => assertRestrictedRoleAttributes({ ...safeRole, rolinherit: true }, 'context owner', { requireNoInherit: true }))
      .toThrow(/unsafe/)
    expect(() => assertRuntimeMembershipPath([{
      reachable_role: 'sultanix_auth_app', inherit_path: true, set_path: false, admin_path: false,
    }], 'sultanix_auth_app', 'auth', 160000)).not.toThrow()
    expect(() => assertRuntimeMembershipPath([{
      reachable_role: 'sultanix_auth_app', inherit_path: true, set_path: false, admin_path: true,
    }], 'sultanix_auth_app', 'auth', 160000)).toThrow(/ADMIN OPTION/)
    expect(() => assertRuntimeMembershipPath([
      { reachable_role: 'sultanix_auth_app', inherit_path: true, set_path: false, admin_path: false },
      { reachable_role: 'sultanix_migrator', inherit_path: true, set_path: true, admin_path: false },
    ], 'sultanix_auth_app', 'auth', 160000)).toThrow(/exactly one direct/)
    expect(() => assertRuntimeMembershipPath([{
      reachable_role: 'sultanix_auth_app', inherit_path: false, set_path: true, admin_path: false,
    }], 'sultanix_auth_app', 'auth', 160000)).toThrow(/membership path/)
    expect(() => assertRuntimeMembershipPath([{
      reachable_role: 'sultanix_auth_app', inherit_path: true, set_path: true, admin_path: false,
    }], 'sultanix_auth_app', 'auth', 160000)).toThrow(/disable SET ROLE/)
    expect(() => assertRuntimeMembershipPath([{
      reachable_role: 'sultanix_auth_app', inherit_path: true, set_path: true, admin_path: false,
    }], 'sultanix_auth_app', 'auth', 150000)).not.toThrow()
    expect(() => assertNoRoleMembershipPaths([{ reachable_role: 'sultanix_context_owner' }], 'sultanix_app'))
      .toThrow(/must not be a member/)
  })

  it('accepts only the direct migration LOGIN-to-migrator edge and its expected transitive owner closure', () => {
    const login = 'sultanix_stage42a_migration_login'
    const paths = [
      {
        reachable_role: 'sultanix_migrator',
        membership_path: `${login} -> sultanix_migrator`,
        inherit_path: false,
        set_path: true,
        admin_path: false,
      },
      {
        reachable_role: 'sultanix_context_owner',
        membership_path: `${login} -> sultanix_migrator -> sultanix_context_owner`,
        inherit_path: false,
        set_path: true,
        admin_path: false,
      },
    ]
    expect(() => assertMigrationLoginMembershipPaths(paths, login)).not.toThrow()

    expect(() => assertMigrationLoginMembershipPaths([...paths, {
      reachable_role: 'synthetic_unapproved_role',
      membership_path: `${login} -> synthetic_unapproved_role`,
      inherit_path: false,
      set_path: true,
      admin_path: false,
    }], login)).toThrow(/exactly the direct migrator membership/)
    expect(() => assertMigrationLoginMembershipPaths([paths[0], paths[0]], login))
      .toThrow(/exactly the direct migrator membership/)
    expect(() => assertMigrationLoginMembershipPaths([paths[0], null], login))
      .toThrow(/catalog is incomplete/)
    expect(() => assertMigrationLoginMembershipPaths([
      paths[0], { ...paths[1], membership_path: `${login} -> sultanix_context_owner` },
    ], login)).toThrow(/exactly the direct migrator membership/)
    expect(() => assertMigrationLoginMembershipPaths(paths.map((path) =>
      path.reachable_role === 'sultanix_migrator' ? { ...path, inherit_path: true } : path,
    ), login)).toThrow(/NOINHERIT/)
    expect(() => assertMigrationLoginMembershipPaths(paths.map((path) =>
      path.reachable_role === 'sultanix_migrator' ? { ...path, set_path: false } : path,
    ), login)).toThrow(/SET-eligible/)
    expect(() => assertMigrationLoginMembershipPaths(paths.map((path) =>
      path.reachable_role === 'sultanix_migrator' ? { ...path, admin_path: true } : path,
    ), login)).toThrow(/non-admin/)
  })

  it('reports migration-path failures without swallowing the fail-closed assertion', () => {
    const output = []
    const diagnostics = createDiagnostics({
      stdout: { write: (line) => output.push(line) },
      summaryPath: undefined,
    })
    const login = 'sultanix_stage42a_migration_login'
    const approved = {
      reachable_role: 'sultanix_migrator',
      membership_path: `${login} -> sultanix_migrator`,
      inherit_path: false,
      set_path: true,
      admin_path: false,
    }
    let continuedAfterFailure = false
    diagnostics.startPhase(DIAGNOSTIC_PHASE.VERIFIER_MEMBERSHIPS,
      DIAGNOSTIC_ASSERTION.VERIFIER_ROLE_MEMBERSHIPS)
    try {
      diagnostics.withAssertion(DIAGNOSTIC_ASSERTION.MIGRATION_LOGIN_PATHS,
        () => assertMigrationLoginMembershipPaths([approved, approved], login))
      continuedAfterFailure = true
    } catch (error) {
      diagnostics.fail(error)
    }

    expect(continuedAfterFailure).toBe(false)
    expect(output.join('')).toContain('"event":"FAIL"')
    expect(output.join('')).toContain('"assertion":"verifier.migration-login-paths"')
  })

  it('rejects unexpected incoming members and unsafe membership-edge options', () => {
    const incoming = [{
      group_role: 'sultanix_context_owner', member_role: 'sultanix_migrator',
      member_rolinherit: false, admin_option: false, inherit_option: false, set_option: true,
    }]
    expect(() => assertIncomingRoleMemberships(incoming, 'sultanix_context_owner', [
      { member_role: 'sultanix_migrator', inherit_option: false, set_option: true },
    ], 160000)).not.toThrow()
    expect(() => assertIncomingRoleMemberships([...incoming, {
      ...incoming[0], member_role: 'synthetic_rogue_login',
    }], 'sultanix_context_owner', [
      { member_role: 'sultanix_migrator', inherit_option: false, set_option: true },
    ], 160000)).toThrow(/exactly the approved incoming/)
    expect(() => assertIncomingRoleMemberships([{
      ...incoming[0], admin_option: true,
    }], 'sultanix_context_owner', [
      { member_role: 'sultanix_migrator', inherit_option: false, set_option: true },
    ], 160000)).toThrow(/unsafe ADMIN OPTION/)
    expect(() => assertIncomingRoleMemberships([{
      ...incoming[0], inherit_option: true,
    }], 'sultanix_context_owner', [
      { member_role: 'sultanix_migrator', inherit_option: false, set_option: true },
    ], 160000)).toThrow(/unsafe ADMIN OPTION/)
  })

  it('accepts catalog-shaped parameterized SECURITY DEFINER identities and checks authorize ownership and exact grants', () => {
    const catalogNames = {
      'sultanix.verify_context_proof(text, text, text)': 'sultanix.verify_context_proof(proof_key_id text, proof_payload text, proof_signature text)',
      'sultanix.authorize_tenant_context(text, text, text)': 'sultanix.authorize_tenant_context(proof_key_id text, proof_payload text, proof_signature text)',
      'sultanix.context_actor_has_permission(text)': 'sultanix.context_actor_has_permission(requested_permission text)',
      'sultanix.context_can_delegate_permission(text)': 'sultanix.context_can_delegate_permission(requested_permission text)',
      'sultanix.context_can_assign_role(uuid)': 'sultanix.context_can_assign_role(target_role_id uuid)',
    }
    const approved = Object.entries(TENANT_SECURITY_DEFINER_OWNERS).map(([identity, owner]) => ({
      object_name: catalogNames[identity] ?? identity,
      owner,
      security_definer: true,
      security_definer_acl: identity === 'sultanix.authorize_tenant_context(text, text, text)'
        ? ['sultanix.authorize_tenant_context(proof_key_id text, proof_payload text, proof_signature text)|sultanix_app|sultanix_context_owner|EXECUTE|false']
        : identity === 'sultanix.context_valid()'
          ? ['sultanix.context_valid()|sultanix_app|sultanix_context_owner|EXECUTE|false']
          : identity === 'sultanix.current_user_id()'
            ? ['sultanix.current_user_id()|sultanix_app|sultanix_context_owner|EXECUTE|false']
            : [],
    }))
    const authorize = approved.find((row) => row.object_name === catalogNames['sultanix.authorize_tenant_context(text, text, text)'])
    expect(authorize).toMatchObject({ owner: 'sultanix_context_owner', security_definer: true })
    expect(authorize?.security_definer_acl).toEqual([
      'sultanix.authorize_tenant_context(proof_key_id text, proof_payload text, proof_signature text)|sultanix_app|sultanix_context_owner|EXECUTE|false',
    ])
    expect(() => assertTenantSecurityDefinerOwnership(approved)).not.toThrow()
    expect(() => assertTenantSecurityDefinerOwnership(approved.map((row) => row === authorize
      ? { ...row, owner: 'postgres' } : row))).toThrow(/unexpected inventory or owners/)
    expect(() => assertTenantSecurityDefinerOwnership(approved.map((row) => row === authorize
      ? { ...row, security_definer_acl: [...row.security_definer_acl, 'sultanix.authorize_tenant_context(proof_key_id text, proof_payload text, proof_signature text)|rogue|postgres|EXECUTE|false'] }
      : row))).toThrow(/unexpected direct execution ACLs/)
    expect(() => assertTenantSecurityDefinerOwnership(approved.map((row, index) => index === 0
      ? { ...row, owner: 'postgres' } : row))).toThrow(/unexpected inventory or owners/)
    expect(() => assertTenantSecurityDefinerOwnership(approved.slice(1))).toThrow(/unexpected inventory or owners/)
    expect(() => assertTenantSecurityDefinerOwnership(approved.map((row, index) => index === 0
      ? { ...row, security_definer_acl: [...row.security_definer_acl, 'sultanix.verify_context_proof()|rogue|postgres|EXECUTE|false'] } : row)))
      .toThrow(/unexpected direct execution ACLs/)
    expect(() => assertTenantSecurityDefinerOwnership([...approved, {
      object_name: 'sultanix.unreviewed()', owner: 'sultanix_context_owner', security_definer: true,
      security_definer_acl: [],
    }])).toThrow(/unexpected inventory or owners/)
  })

  it('requires tenant LOGIN ownership and effective ACLs to match the isolated app group', () => {
    const safe = {
      schemas: [
        { object_kind: 'schema', object_name: 'public', owner: 'pg_database_owner', login_usage: true, group_usage: true, login_create: false, group_create: false, direct_login_acl: [], grantable_acl: [], public_acl: ['USAGE'] },
        { object_kind: 'schema', object_name: 'sultanix', owner: 'sultanix_migrator', login_usage: true, group_usage: true, login_create: false, group_create: false, direct_login_acl: [], grantable_acl: [], public_acl: [] },
      ],
      relations: [{
        object_kind: 'relation', object_name: 'public.customers', owner: 'sultanix_migrator',
        login_privileges: ['DELETE', 'INSERT', 'SELECT', 'UPDATE'], group_privileges: ['DELETE', 'INSERT', 'SELECT', 'UPDATE'],
        direct_login_acl: [], grantable_acl: [], public_acl: [],
      }],
      sequences: [],
      functions: [
        ['authorize_tenant_context(proof_key_id text, proof_payload text, proof_signature text)', 'sultanix_context_owner'],
        ['context_claim(claim_index integer)', 'sultanix_migrator'],
        ['context_valid()', 'sultanix_context_owner'],
        ['current_branch_id()', 'sultanix_migrator'],
        ['current_business_id()', 'sultanix_migrator'],
        ['current_permission()', 'sultanix_migrator'],
        ['current_user_id()', 'sultanix_context_owner'],
        ['reject_audit_truncate()', 'sultanix_migrator'],
      ].map(([name, grantor]) => ({
        object_kind: 'function', object_name: `sultanix.${name}`, owner: grantor,
        security_definer: name !== 'reject_audit_truncate', login_execute: true, group_execute: true,
        direct_login_acl: [], grantable_acl: [], public_execute: false,
        group_acl: [`${grantor}|EXECUTE|false`],
      })),
      otherOwnerships: [],
    }
    expect(() => assertTenantRuntimeCatalog(safe, 'synthetic_tenant_login', 'sultanix_app')).not.toThrow()
    const authorizeFunction = safe.functions.find((row) => row.object_name.startsWith('sultanix.authorize_tenant_context('))
    expect(authorizeFunction).toMatchObject({ owner: 'sultanix_context_owner', group_acl: ['sultanix_context_owner|EXECUTE|false'] })
    expect(() => assertTenantRuntimeCatalog({
      ...safe,
      functions: safe.functions.map((row) => row === authorizeFunction ? { ...row, owner: 'synthetic_tenant_login' } : row),
    }, 'synthetic_tenant_login', 'sultanix_app')).toThrow(/owns protected tenant object/)
    expect(() => assertTenantRuntimeCatalog({
      ...safe,
      functions: safe.functions.map((row) => row === authorizeFunction
        ? { ...row, group_acl: ['rogue|EXECUTE|false'] } : row),
    }, 'synthetic_tenant_login', 'sultanix_app')).toThrow(/unexpected direct function EXECUTE ACLs/)
    expect(() => assertTenantRuntimeCatalog({
      ...safe,
      relations: safe.relations.map((row) => ({ ...row, owner: 'synthetic_tenant_login' })),
    }, 'synthetic_tenant_login', 'sultanix_app')).toThrow(/owns protected tenant object/)
    expect(() => assertTenantRuntimeCatalog({
      ...safe,
      relations: safe.relations.map((row) => ({ ...row, direct_login_acl: ['UPDATE'] })),
    }, 'synthetic_tenant_login', 'sultanix_app')).toThrow(/direct ACL/)
    expect(() => assertTenantRuntimeCatalog({
      ...safe,
      relations: safe.relations.map((row) => ({ ...row, login_privileges: ['DELETE', 'INSERT', 'SELECT', 'TRUNCATE', 'UPDATE'] })),
    }, 'synthetic_tenant_login', 'sultanix_app')).toThrow(/effective privileges/)
    expect(() => assertTenantRuntimeCatalog({
      ...safe,
      relations: safe.relations.map((row) => ({
        ...row, login_privileges: ['DELETE', 'INSERT', 'SELECT', 'TRUNCATE', 'UPDATE'],
        group_privileges: ['DELETE', 'INSERT', 'SELECT', 'TRUNCATE', 'UPDATE'],
      })),
    }, 'synthetic_tenant_login', 'sultanix_app')).toThrow(/unexpected effective relation/)
    expect(() => assertTenantRuntimeCatalog({
      ...safe,
      functions: safe.functions.map((row, index) => index === 0
        ? { ...row, group_acl: [...row.group_acl, 'sultanix_migrator|EXECUTE|false'] } : row),
    }, 'synthetic_tenant_login', 'sultanix_app')).toThrow(/unexpected direct function EXECUTE ACLs/)
    expect(() => assertTenantRuntimeCatalog({
      ...safe,
      sequences: [{ object_kind: 'sequence', object_name: 'public.customer_id_seq', owner: 'sultanix_migrator', login_privileges: ['USAGE'], group_privileges: ['USAGE'], direct_login_acl: [], grantable_acl: ['synthetic_tenant_login:USAGE'], public_acl: [] }],
    }, 'synthetic_tenant_login', 'sultanix_app')).toThrow(/grant option/)
    expect(() => assertTenantRuntimeCatalog({
      ...safe,
      functions: safe.functions.map((row) => ({ ...row, public_execute: true })),
    }, 'synthetic_tenant_login', 'sultanix_app')).toThrow(/PUBLIC can execute/)
    expect(() => assertTenantRuntimeCatalog({
      ...safe,
      schemas: safe.schemas.map((row) => row.object_name === 'sultanix' ? { ...row, login_create: true } : row),
    }, 'synthetic_tenant_login', 'sultanix_app')).toThrow(/schema privileges/)
  })
})
