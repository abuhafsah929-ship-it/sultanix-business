export const MIGRATION_TARGET_SCHEMAS = ['public', 'sultanix', 'auth', 'drizzle']

/** Validate the direct LOGIN -> migrator -> context-owner graph. */
export function assertMigrationMembershipGraph(rows, login, serverVersion) {
  const outgoing = (role) => rows
    .filter((edge) => edge.member_role === role)
    .map((edge) => edge.granted_role)
    .sort()
  if (outgoing(login).join(',') !== 'sultanix_migrator'
    || outgoing('sultanix_migrator').join(',') !== 'sultanix_context_owner'
    || outgoing('sultanix_context_owner').length !== 0) {
    throw new Error('Migration membership graph must be exactly LOGIN -> sultanix_migrator -> sultanix_context_owner, with no other memberships.')
  }
  const migrationEdges = rows.filter((edge) =>
    [login, 'sultanix_migrator', 'sultanix_context_owner'].includes(edge.member_role))
  if (migrationEdges.some((edge) => edge.admin_option === true)) {
    throw new Error('Migration role memberships must not include ADMIN OPTION.')
  }
  if (serverVersion >= 160000 && migrationEdges.some((edge) =>
    edge.inherit_option !== false || edge.set_option !== true)) {
    throw new Error('Migration role memberships must be SET-eligible and NOINHERIT on each PostgreSQL 16+ edge.')
  }
}

/** Verify the complete direct member set of every protected group. */
export function assertProtectedGroupMemberships(rows, migrationLogin, serverVersion) {
  if (!Array.isArray(rows)) throw new Error('Protected role membership catalog is incomplete.')
  const groups = ['sultanix_app', 'sultanix_auth_app', 'sultanix_context_owner', 'sultanix_migrator']
  const incoming = (group) => rows.filter((edge) => edge.granted_role === group)
  const assertOne = (group, expectedMember, options) => {
    const edges = incoming(group)
    if (edges.length !== 1 || edges[0].member_role !== expectedMember || edges[0].admin_option
      || typeof edges[0].member_rolinherit !== 'boolean'
      || edges[0].member_rolinherit !== options.inherit) {
      throw new Error(`${group} must have exactly the approved incoming member ${expectedMember}.`)
    }
    if (serverVersion >= 160000
      && (edges[0].inherit_option !== options.inherit || edges[0].set_option !== options.set)) {
      throw new Error(`${group} membership edge has unsafe INHERIT or SET options.`)
    }
    return edges[0]
  }
  const assertRuntimeMember = (group) => {
    const edge = incoming(group)
    if (edge.length !== 1 || !edge[0].member_rolcanlogin || edge[0].member_rolsuper
      || edge[0].member_rolbypassrls || !edge[0].member_rolinherit
      || edge[0].member_rolcreaterole || edge[0].member_rolcreatedb || edge[0].member_rolreplication) {
      throw new Error(`${group} must have exactly one restricted LOGIN member.`)
    }
    assertOne(group, edge[0].member_role, { inherit: true, set: false })
  }
  assertRuntimeMember('sultanix_app')
  assertRuntimeMember('sultanix_auth_app')
  const ownerEdge = assertOne('sultanix_context_owner', 'sultanix_migrator', { inherit: false, set: true })
  if (ownerEdge.member_rolcanlogin || ownerEdge.member_rolsuper || ownerEdge.member_rolbypassrls
    || ownerEdge.member_rolcreaterole || ownerEdge.member_rolcreatedb || ownerEdge.member_rolreplication) {
    throw new Error('sultanix_context_owner may only be granted to the restricted NOLOGIN migrator role.')
  }
  const migrationEdge = assertOne('sultanix_migrator', migrationLogin, { inherit: false, set: true })
  if (!migrationEdge.member_rolcanlogin || migrationEdge.member_rolsuper || migrationEdge.member_rolbypassrls
    || migrationEdge.member_rolinherit || migrationEdge.member_rolcreaterole
    || migrationEdge.member_rolcreatedb || migrationEdge.member_rolreplication) {
    throw new Error('sultanix_migrator may only be granted to the restricted NOINHERIT migration LOGIN.')
  }
  if (groups.some((group) => incoming(group).length === 0)) {
    throw new Error('A protected group has no approved direct member.')
  }
}

/** Validate only the connecting LOGIN's privileges, before SET ROLE is used. */
export function assertMigrationLoginBoundary(snapshot) {
  if (!snapshot?.login || snapshot.active_role !== snapshot.login) {
    throw new Error('Migration connection must start as its actual LOGIN, without an initial SET ROLE.')
  }

  const requiredArrays = [
    'database_acl', 'owned_schemas', 'schemas_with_create', 'schemas_with_usage', 'direct_schema_create',
    'direct_schema_privileges', 'owned_objects',
    'objects_with_relation_privileges', 'direct_relation_acl', 'sequences_with_privileges',
    'direct_sequence_acl', 'direct_function_acl',
    'security_definer_functions_with_execute', 'dangerous_grant_options',
    'objects_with_ddl_privileges',
  ]
  if (requiredArrays.some((field) => !Array.isArray(snapshot[field]))) {
    throw new Error('Migration LOGIN audit result is incomplete; refusing to assume sultanix_migrator.')
  }

  const violations = []
  for (const entry of snapshot.database_acl) {
    const [grantee, privilege, grantable] = String(entry).split(':')
    if (grantee !== 'PUBLIC' || !['CONNECT', 'TEMPORARY', 'TEMP'].includes(privilege) || grantable !== 'false') {
      violations.push(`has unexpected database ACL/grant option: ${entry}`)
    }
  }
  if (snapshot.owns_database) violations.push('owns the current database')
  if (snapshot.database_create || snapshot.database_direct_create) violations.push('has direct database CREATE authority')
  if (snapshot.owned_schemas?.length) violations.push(`owns schemas: ${snapshot.owned_schemas.join(', ')}`)
  if (snapshot.schemas_with_create?.length) violations.push(`has schema CREATE authority: ${snapshot.schemas_with_create.join(', ')}`)
  if (snapshot.direct_schema_create?.length) violations.push(`has direct schema CREATE grants: ${snapshot.direct_schema_create.join(', ')}`)
  const unexpectedSchemaPrivileges = snapshot.direct_schema_privileges
    .filter((entry) => entry !== 'public:PUBLIC:USAGE')
  if (unexpectedSchemaPrivileges.length) {
    violations.push(`has unexpected protected-schema privileges: ${unexpectedSchemaPrivileges.join(', ')}`)
  }
  if (snapshot.owned_objects?.length) violations.push(`owns protected objects: ${snapshot.owned_objects.join(', ')}`)
  if (snapshot.objects_with_relation_privileges?.length) {
    violations.push(`has protected relation privileges: ${snapshot.objects_with_relation_privileges.join(', ')}`)
  }
  if (snapshot.direct_relation_acl?.length) {
    violations.push(`has direct protected relation ACLs: ${snapshot.direct_relation_acl.join(', ')}`)
  }
  if (snapshot.sequences_with_privileges?.length) {
    violations.push(`has protected sequence privileges: ${snapshot.sequences_with_privileges.join(', ')}`)
  }
  if (snapshot.direct_sequence_acl?.length) {
    violations.push(`has direct protected sequence ACLs: ${snapshot.direct_sequence_acl.join(', ')}`)
  }
  if (snapshot.direct_function_acl?.length) {
    violations.push(`has direct protected function ACLs: ${snapshot.direct_function_acl.join(', ')}`)
  }
  if (snapshot.security_definer_functions_with_execute?.length) {
    violations.push(`can execute protected SECURITY DEFINER functions: ${snapshot.security_definer_functions_with_execute.join(', ')}`)
  }
  if (snapshot.dangerous_grant_options?.length) {
    violations.push(`has protected grant options: ${snapshot.dangerous_grant_options.join(', ')}`)
  }
  if (snapshot.objects_with_ddl_privileges?.length) {
    violations.push(`has direct protected-object DDL privileges: ${snapshot.objects_with_ddl_privileges.join(', ')}`)
  }

  if (violations.length) {
    throw new Error(`Migration LOGIN must have no direct DDL authority before SET ROLE sultanix_migrator (${violations.join('; ')}).`)
  }
}

/** Confirm DDL capability is obtained only after the approved role transition. */
export function assertMigratorRoleActive(snapshot) {
  if (snapshot?.active_role !== 'sultanix_migrator'
    || !snapshot.database_create || !snapshot.public_schema_create) {
    throw new Error('sultanix_migrator must be active and hold the required migration DDL privileges before migrations run.')
  }
}
