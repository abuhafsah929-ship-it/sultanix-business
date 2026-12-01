export const AUTH_TABLES = ['account', 'rateLimit', 'session', 'user', 'verification']

const TENANT_APP_DML_TABLES = new Set([
  'public.businesses', 'public.branches', 'public.roles', 'public.role_permissions',
  'public.business_memberships', 'public.branch_memberships', 'public.customers',
  'public.employees', 'public.inventory_items', 'public.financial_records',
])
const TENANT_SECURITY_DEFINER_ACL = [
  'sultanix.authorize_tenant_context(text, text, text)|sultanix_app|sultanix_context_owner|EXECUTE|false',
  'sultanix.context_valid()|sultanix_app|sultanix_context_owner|EXECUTE|false',
  'sultanix.current_user_id()|sultanix_app|sultanix_context_owner|EXECUTE|false',
]

export const TENANT_SECURITY_DEFINER_OWNERS = Object.freeze({
  'sultanix.verify_context_proof(text, text, text)': 'sultanix_context_owner',
  'sultanix.context_valid()': 'sultanix_context_owner',
  'sultanix.current_user_id()': 'sultanix_context_owner',
  'sultanix.authorize_tenant_context(text, text, text)': 'sultanix_context_owner',
  'sultanix.trusted_maintenance_session()': 'sultanix_context_owner',
  'sultanix.context_actor_role_id()': 'sultanix_context_owner',
  'sultanix.context_actor_has_permission(text)': 'sultanix_context_owner',
  'sultanix.context_actor_is_owner()': 'sultanix_context_owner',
  'sultanix.context_can_delegate_permission(text)': 'sultanix_context_owner',
  'sultanix.context_can_assign_role(uuid)': 'sultanix_context_owner',
  'sultanix.guard_role_catalog_write()': 'sultanix_context_owner',
  'sultanix.guard_role_permission_write()': 'sultanix_context_owner',
  'sultanix.guard_business_membership_write()': 'sultanix_context_owner',
  'sultanix.guard_branch_membership_write()': 'sultanix_context_owner',
})

const TENANT_APP_FUNCTION_GRANTS = [
  'sultanix.authorize_tenant_context(text, text, text)|sultanix_context_owner|EXECUTE|false',
  'sultanix.context_claim(integer)|sultanix_migrator|EXECUTE|false',
  'sultanix.context_valid()|sultanix_context_owner|EXECUTE|false',
  'sultanix.current_branch_id()|sultanix_migrator|EXECUTE|false',
  'sultanix.current_business_id()|sultanix_migrator|EXECUTE|false',
  'sultanix.current_permission()|sultanix_migrator|EXECUTE|false',
  'sultanix.current_user_id()|sultanix_context_owner|EXECUTE|false',
  'sultanix.reject_audit_truncate()|sultanix_migrator|EXECUTE|false',
]

// The approved identifiers use the type-only identity signature. Some
// PostgreSQL-compatible catalog deparsers include input argument names, so
// normalize only the known signatures here rather than stripping names from
// arbitrary function identities.
const TENANT_FUNCTION_IDENTITY_ALIASES = Object.freeze({
  'sultanix.verify_context_proof(proof_key_id text, proof_payload text, proof_signature text)': 'sultanix.verify_context_proof(text, text, text)',
  'sultanix.authorize_tenant_context(proof_key_id text, proof_payload text, proof_signature text)': 'sultanix.authorize_tenant_context(text, text, text)',
  'sultanix.context_actor_has_permission(requested_permission text)': 'sultanix.context_actor_has_permission(text)',
  'sultanix.context_can_delegate_permission(requested_permission text)': 'sultanix.context_can_delegate_permission(text)',
  'sultanix.context_can_assign_role(target_role_id uuid)': 'sultanix.context_can_assign_role(uuid)',
  'sultanix.context_claim(claim_index integer)': 'sultanix.context_claim(integer)',
})

export const canonicalTenantFunctionName = (name) => TENANT_FUNCTION_IDENTITY_ALIASES[name] ?? name
export const canonicalTenantFunctionAcl = (entry) => {
  const separator = entry.indexOf('|')
  if (separator < 0) return entry
  return `${canonicalTenantFunctionName(entry.slice(0, separator))}${entry.slice(separator)}`
}

export const AUTH_EXPLICIT_INDEXES = [
  { name: 'auth_account_user_id_idx', table: 'account', unique: false },
  { name: 'auth_rate_limit_key_uidx', table: 'rateLimit', unique: true },
  { name: 'auth_session_token_uidx', table: 'session', unique: true },
  { name: 'auth_session_user_id_idx', table: 'session', unique: false },
  { name: 'auth_user_email_uidx', table: 'user', unique: true },
  { name: 'auth_verification_identifier_idx', table: 'verification', unique: false },
]

export const AUTH_POLICIES = AUTH_TABLES.map((table) => ({
  table,
  name: `auth_${table === 'rateLimit' ? 'rate_limit' : table}_service_access`,
  command: 'ALL',
  roles: ['sultanix_auth_app'],
  permissive: true,
  using: 'true',
  check: 'true',
}))

const normalizeExpression = (value) => String(value ?? '').replace(/[()\s]/g, '').toLowerCase()
const sorted = (values) => [...values].sort()

export function assertAuthRelationInventory(rows) {
  const tables = rows.filter((row) => ['r', 'p'].includes(row.relkind))
  if (tables.length !== AUTH_TABLES.length
    || sorted(tables.map((row) => row.relname)).join('|') !== sorted(AUTH_TABLES).join('|')
    || tables.some((row) => row.relkind !== 'r' || row.owner !== 'sultanix_migrator')) {
    throw new Error('Auth schema must contain exactly the five expected ordinary tables owned by sultanix_migrator.')
  }

  const primaryIndexes = rows.filter((row) => row.relkind === 'i' && row.is_primary)
  if (primaryIndexes.length !== AUTH_TABLES.length
    || sorted(primaryIndexes.map((row) => row.parent_name)).join('|') !== sorted(AUTH_TABLES).join('|')
    || primaryIndexes.some((row) => row.owner !== 'sultanix_migrator' || !row.is_unique)) {
    throw new Error('Every auth table must have exactly one migrator-owned primary-key index.')
  }

  const explicitIndexes = rows.filter((row) => row.relkind === 'i' && !row.is_primary)
  const actualIndexes = explicitIndexes.map((row) => ({
    name: row.relname,
    table: row.parent_name,
    unique: Boolean(row.is_unique),
  }))
  const expectedIndexes = AUTH_EXPLICIT_INDEXES.map((row) => ({ ...row }))
  const serialize = (row) => `${row.name}|${row.table}|${row.unique}`
  if (actualIndexes.length !== expectedIndexes.length
    || sorted(actualIndexes.map(serialize)).join('\n') !== sorted(expectedIndexes.map(serialize)).join('\n')
    || explicitIndexes.some((row) => row.owner !== 'sultanix_migrator' || !row.is_valid || !row.is_ready)) {
    throw new Error('Auth schema has missing, unexpected, invalid, or incorrectly-owned indexes.')
  }

  const unexpectedRelations = rows.filter((row) => !['r', 'p', 'i'].includes(row.relkind))
  if (unexpectedRelations.length) {
    throw new Error(`Unexpected auth relation(s): ${unexpectedRelations.map((row) => `${row.relkind}:${row.relname}`).join(', ')}.`)
  }
}

export function assertAuthTypeInventory(rows) {
  const expected = new Set(AUTH_TABLES.flatMap((table) => [table, `_${table}`]))
  const actual = rows.map((row) => row.typname)
  if (actual.length !== expected.size || actual.some((name) => !expected.has(name))
    || rows.some((row) => !['table_row', 'table_array'].includes(row.kind))) {
    throw new Error(`Unexpected auth type(s): ${actual.filter((name) => !expected.has(name)).join(', ') || 'missing expected implicit table types'}.`)
  }
}

export function assertNoUnexpectedAuthObjects(rows, objectKind) {
  if (rows.length) {
    throw new Error(`Unexpected auth ${objectKind}: ${rows.map((row) => row.object_name).join(', ')}.`)
  }
}

export function assertAuthPolicies(rows) {
  const serialize = (row) => JSON.stringify({
    table: row.tablename,
    name: row.policyname,
    command: row.cmd,
    roles: sorted(row.roles),
    permissive: row.permissive === true || row.permissive === 'PERMISSIVE',
    using: normalizeExpression(row.qual),
    check: normalizeExpression(row.with_check),
  })
  const expected = AUTH_POLICIES.map((policy) => serialize({
    tablename: policy.table,
    policyname: policy.name,
    cmd: policy.command,
    roles: policy.roles,
    permissive: policy.permissive,
    qual: policy.using,
    with_check: policy.check,
  }))
  const actual = rows.map(serialize)
  if (actual.length !== expected.length || sorted(actual).join('\n') !== sorted(expected).join('\n')) {
    throw new Error('Auth policies do not exactly match the approved five service policies.')
  }
}

export function assertRestrictedRoleAttributes(role, label, { requireNoInherit = false } = {}) {
  const requiredFlags = ['rolcanlogin', 'rolsuper', 'rolbypassrls', 'rolcreaterole', 'rolcreatedb', 'rolreplication', 'rolinherit']
  if (!role || requiredFlags.some((flag) => typeof role[flag] !== 'boolean')
    || role.rolcanlogin || role.rolsuper || role.rolbypassrls
    || role.rolcreaterole || role.rolcreatedb || role.rolreplication
    || (requireNoInherit && role.rolinherit)) {
    throw new Error(`${label} role has unsafe LOGIN, SUPERUSER, BYPASSRLS, CREATEROLE, CREATEDB, REPLICATION, or INHERIT attributes.`)
  }
}

export function assertTenantSecurityDefinerOwnership(functions) {
  if (!Array.isArray(functions) || functions.some((row) => typeof row.object_name !== 'string'
    || typeof row.owner !== 'string' || typeof row.security_definer !== 'boolean'
    || !Array.isArray(row.security_definer_acl)
    || row.security_definer_acl.some((entry) => typeof entry !== 'string'))) {
    throw new Error('Tenant SECURITY DEFINER ownership/ACL catalog is incomplete.')
  }
  const actual = functions.filter((row) => row.security_definer)
  if (actual.length !== Object.keys(TENANT_SECURITY_DEFINER_OWNERS).length
    || actual.some((row) => TENANT_SECURITY_DEFINER_OWNERS[canonicalTenantFunctionName(row.object_name)] !== row.owner)) {
    throw new Error('Tenant SECURITY DEFINER functions have unexpected inventory or owners.')
  }
  const actualAcl = actual.flatMap((row) => row.security_definer_acl.map(canonicalTenantFunctionAcl)).sort()
  if (JSON.stringify(actualAcl) !== JSON.stringify([...TENANT_SECURITY_DEFINER_ACL].sort())) {
    throw new Error('Tenant SECURITY DEFINER functions have unexpected direct execution ACLs or grant options.')
  }
}

export function assertIncomingRoleMemberships(rows, groupRole, expectedMembers, serverVersion) {
  if (!Array.isArray(rows) || rows.some((row) => row.group_role !== groupRole
    || typeof row.member_role !== 'string' || typeof row.admin_option !== 'boolean'
    || typeof row.member_rolinherit !== 'boolean')) {
    throw new Error(`Incoming membership catalog for ${groupRole} is incomplete.`)
  }
  const actualMembers = rows.map((row) => row.member_role).sort()
  const expected = [...expectedMembers].sort((a, b) => a.member_role.localeCompare(b.member_role))
  if (JSON.stringify(actualMembers) !== JSON.stringify(expected.map((entry) => entry.member_role))) {
    throw new Error(`${groupRole} must have exactly the approved incoming role memberships.`)
  }
  if (rows.some((row) => {
    const edge = expected.find((item) => item.member_role === row.member_role)
    return row.admin_option
      || (serverVersion >= 160000
        ? row.inherit_option !== edge.inherit_option || row.set_option !== edge.set_option
        : row.member_rolinherit !== edge.inherit_option)
  })) {
    throw new Error(`${groupRole} membership edges contain unsafe ADMIN OPTION, INHERIT, or SET options.`)
  }
}

export function assertRuntimeMembershipPath(rows, allowedRole, label, serverVersion) {
  if (!Array.isArray(rows) || rows.length !== 1) {
    throw new Error(`${label} login must have exactly one direct membership path to ${allowedRole}.`)
  }
  const path = rows[0]
  if (path.reachable_role !== allowedRole || path.admin_path !== false || path.inherit_path !== true
    || typeof path.set_path !== 'boolean'
    || (serverVersion >= 160000 && path.set_path !== false)) {
    throw new Error(`${label} membership path must inherit only ${allowedRole}, have no ADMIN OPTION, and disable SET ROLE where PostgreSQL supports per-edge SET options.`)
  }
}

/** Validate the one direct migration membership and its exact approved closure. */
export function assertMigrationLoginMembershipPaths(rows, migrationLogin) {
  const expectedPaths = [
    `${migrationLogin} -> sultanix_migrator|sultanix_migrator`,
    `${migrationLogin} -> sultanix_migrator -> sultanix_context_owner|sultanix_context_owner`,
  ].sort()
  if (!Array.isArray(rows)) {
    throw new Error('Migration LOGIN membership path catalog is incomplete.')
  }
  if (rows.length !== expectedPaths.length) {
    throw new Error('Migration LOGIN must have exactly the direct migrator membership and approved transitive context-owner path.')
  }
  if (rows.some((row) => row === null || typeof row !== 'object' || Array.isArray(row)
    || typeof row.membership_path !== 'string'
    || typeof row.reachable_role !== 'string'
    || typeof row.inherit_path !== 'boolean'
    || typeof row.set_path !== 'boolean'
    || typeof row.admin_path !== 'boolean')) {
    throw new Error('Migration LOGIN membership path catalog is incomplete.')
  }

  const actualPaths = rows.map((row) => `${row.membership_path}|${row.reachable_role}`).sort()
  if (JSON.stringify(actualPaths) !== JSON.stringify(expectedPaths)) {
    throw new Error('Migration LOGIN must have exactly the direct migrator membership and approved transitive context-owner path.')
  }
  if (rows.some((row) => row.inherit_path !== false || row.set_path !== true || row.admin_path !== false)) {
    throw new Error('Migration LOGIN paths must be NOINHERIT, SET-eligible, and non-admin.')
  }
}

export function assertNoRoleMembershipPaths(rows, label) {
  if (!Array.isArray(rows) || rows.length !== 0) {
    throw new Error(`${label} group must not be a member of another role.`)
  }
}

/** Compare actual runtime privileges with the sole approved NOLOGIN group. */
export function assertTenantRuntimeCatalog({ schemas, relations, sequences, functions, otherOwnerships }, login, group) {
  if (!Array.isArray(schemas) || !Array.isArray(relations) || !Array.isArray(sequences)
    || !Array.isArray(functions) || !Array.isArray(otherOwnerships)) {
    throw new Error('Tenant runtime catalog audit is incomplete.')
  }
  const allObjects = [...schemas, ...relations, ...sequences, ...functions, ...otherOwnerships]
  const isStringArray = (value) => Array.isArray(value) && value.every((entry) => typeof entry === 'string')
  if (schemas.some((row) => typeof row.object_name !== 'string' || typeof row.owner !== 'string'
    || typeof row.login_usage !== 'boolean' || typeof row.group_usage !== 'boolean'
    || typeof row.login_create !== 'boolean' || typeof row.group_create !== 'boolean'
    || !isStringArray(row.direct_login_acl) || !isStringArray(row.grantable_acl)
    || !isStringArray(row.public_acl))
    || [...relations, ...sequences].some((row) => typeof row.object_name !== 'string' || typeof row.owner !== 'string'
      || !isStringArray(row.login_privileges) || !isStringArray(row.group_privileges)
      || !isStringArray(row.direct_login_acl) || !isStringArray(row.grantable_acl) || !isStringArray(row.public_acl))
    || functions.some((row) => typeof row.object_name !== 'string' || typeof row.owner !== 'string'
      || typeof row.security_definer !== 'boolean' || typeof row.login_execute !== 'boolean'
      || typeof row.group_execute !== 'boolean' || typeof row.public_execute !== 'boolean'
      || !isStringArray(row.direct_login_acl) || !isStringArray(row.grantable_acl)
      || !isStringArray(row.group_acl))
    || otherOwnerships.some((row) => typeof row.object_name !== 'string' || typeof row.owner !== 'string')) {
    throw new Error('Tenant runtime catalog audit returned incomplete ownership or ACL data.')
  }

  for (const object of allObjects) {
    if (object.owner === login || object.owner === group) {
      throw new Error(`Runtime role owns protected tenant object ${object.object_name}.`)
    }
    if ((object.direct_login_acl ?? []).length) {
      throw new Error(`Runtime LOGIN has direct ACL entries on ${object.object_name}.`)
    }
    if ((object.grantable_acl ?? []).length) {
      throw new Error(`Protected object ${object.object_name} has a grant option for a non-owner role.`)
    }
    if (object.object_kind === 'schema' && object.object_name === 'public') {
      if ((object.public_acl ?? []).some((privilege) => privilege !== 'USAGE')) {
        throw new Error('PUBLIC has unexpected privileges on the public schema.')
      }
    } else if (object.object_kind !== 'function' && (object.public_acl ?? []).length) {
      throw new Error(`Protected tenant object ${object.object_name} has an unexpected PUBLIC ACL.`)
    }
    if (object.object_kind === 'function' && object.security_definer && object.public_execute) {
      throw new Error(`PUBLIC can execute SECURITY DEFINER tenant function ${object.object_name}.`)
    }
  }

  for (const schema of schemas) {
    if (schema.login_create || schema.group_create
      || schema.login_usage !== schema.group_usage || schema.login_create !== schema.group_create) {
      throw new Error(`Tenant runtime schema privileges are unsafe for ${schema.object_name}.`)
    }
  }
  for (const object of [...relations, ...sequences]) {
    if ([...(object.login_privileges ?? [])].sort().join('|')
      !== [...(object.group_privileges ?? [])].sort().join('|')) {
      throw new Error(`Tenant LOGIN has effective privileges beyond or short of ${group} on ${object.object_name}.`)
    }
  }
  for (const relation of relations) {
    const expected = relation.object_name === 'public.audit_events'
      ? ['INSERT', 'SELECT']
      : TENANT_APP_DML_TABLES.has(relation.object_name) ? ['DELETE', 'INSERT', 'SELECT', 'UPDATE'] : []
    if ([...relation.group_privileges].sort().join('|') !== expected.sort().join('|')) {
      throw new Error(`${group} has unexpected effective relation privileges on ${relation.object_name}.`)
    }
  }
  for (const sequence of sequences) {
    if (sequence.group_privileges.length) {
      throw new Error(`${group} must not have sequence privileges on ${sequence.object_name}.`)
    }
  }
  for (const fn of functions) {
    if (fn.login_execute !== fn.group_execute
      || (fn.security_definer && fn.public_execute)) {
      throw new Error(`Tenant function EXECUTE boundary is unsafe for ${fn.object_name}.`)
    }
  }
  const actualGroupFunctionGrants = functions.flatMap((fn) => fn.group_acl.map((entry) =>
    canonicalTenantFunctionAcl(`${fn.object_name}|${entry}`))).sort()
  if (JSON.stringify(actualGroupFunctionGrants) !== JSON.stringify([...TENANT_APP_FUNCTION_GRANTS].sort())) {
    throw new Error(`${group} has unexpected direct function EXECUTE ACLs.`)
  }
}

export function assertAclEntries(rows, expectedRows, label) {
  const serialize = (row) => `${row.grantor}|${row.grantee}|${row.privilege_type}|${Boolean(row.is_grantable)}`
  const actual = rows.map(serialize)
  const expected = expectedRows.map(serialize)
  if (actual.length !== expected.length || sorted(actual).join('\n') !== sorted(expected).join('\n')) {
    throw new Error(`${label} ACL entries are unexpected.`)
  }
}
