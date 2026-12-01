import postgres from 'postgres'
import { createDiagnostics, DIAGNOSTIC_ASSERTION, DIAGNOSTIC_PHASE } from './stage-4-2a-diagnostics.mjs'
import {
  AUTH_TABLES,
  assertAclEntries,
  assertAuthPolicies,
  assertAuthRelationInventory,
  assertAuthTypeInventory,
  assertNoUnexpectedAuthObjects,
  assertIncomingRoleMemberships,
  assertMigrationLoginMembershipPaths,
  assertNoRoleMembershipPaths,
  assertRestrictedRoleAttributes,
  assertRuntimeMembershipPath,
  assertTenantRuntimeCatalog,
  assertTenantSecurityDefinerOwnership,
} from './auth-catalog-contract.mjs'
import {
  assertTenantPolicyCatalog,
  assertTenantRelationSecurity,
} from './tenant-policy-contract.mjs'

const diagnostics = createDiagnostics()
const connections = []
function connect(url) {
  const sql = postgres(url, { max: 1, connect_timeout: 10, idle_timeout: 5, prepare: false })
  connections.push(sql)
  return sql
}

function parsePostgresUrl(name, value) {
  let url
  try {
    url = new URL(value)
  } catch {
    throw new Error(`${name} must be a valid PostgreSQL URL.`)
  }
  if (!['postgres:', 'postgresql:'].includes(url.protocol) || !url.hostname || !url.username) {
    throw new Error(`${name} must identify a PostgreSQL login.`)
  }
  return url
}

try {
  diagnostics.startPhase(DIAGNOSTIC_PHASE.VERIFIER_CONFIGURATION, DIAGNOSTIC_ASSERTION.VERIFIER_CONFIGURATION)
  const env = {
    auth: process.env.BETTER_AUTH_DATABASE_URL?.trim(),
    tenant: process.env.DATABASE_URL?.trim(),
    audit: process.env.AUTH_ROLE_AUDIT_DATABASE_URL?.trim(),
  }
  if (!env.auth || !env.tenant || !env.audit) {
    throw diagnostics.tag(new Error('Required verifier database URLs are missing.'),
      DIAGNOSTIC_ASSERTION.VERIFIER_CONFIGURATION)
  }
  const authUrl = parsePostgresUrl('BETTER_AUTH_DATABASE_URL', env.auth)
  const tenantUrl = parsePostgresUrl('DATABASE_URL', env.tenant)
  const auditUrl = parsePostgresUrl('AUTH_ROLE_AUDIT_DATABASE_URL', env.audit)
  if (authUrl.username === tenantUrl.username || authUrl.username === auditUrl.username
    || tenantUrl.username === auditUrl.username) {
    throw diagnostics.tag(new Error('Runtime connections must use distinct login names.'),
      DIAGNOSTIC_ASSERTION.VERIFIER_CONFIGURATION)
  }
  diagnostics.passPhase(DIAGNOSTIC_PHASE.VERIFIER_CONFIGURATION)

  diagnostics.startPhase(DIAGNOSTIC_PHASE.VERIFIER_CONNECTIONS, DIAGNOSTIC_ASSERTION.VERIFIER_CONNECTIONS)
  const authDb = connect(env.auth)
  const tenantDb = connect(env.tenant)
  const auditDb = connect(env.audit)

  // Authenticate independently with both runtime URLs; do not infer their identity
  // from URL text or from the NOLOGIN group role.
  const [authSession] = await authDb`
    SELECT session_user::text AS login, current_user::text AS active_role,
      current_database() AS database, inet_server_addr()::text AS server_address,
      inet_server_port() AS server_port,
      r.rolcanlogin, r.rolsuper, r.rolbypassrls, r.rolinherit,
      r.rolcreaterole, r.rolcreatedb, r.rolreplication
    FROM pg_catalog.pg_roles r WHERE r.rolname = session_user
  `
  const [tenantSession] = await tenantDb`
    SELECT session_user::text AS login, current_user::text AS active_role,
      current_database() AS database, inet_server_addr()::text AS server_address,
      inet_server_port() AS server_port,
      r.rolcanlogin, r.rolsuper, r.rolbypassrls, r.rolinherit,
      r.rolcreaterole, r.rolcreatedb, r.rolreplication
    FROM pg_catalog.pg_roles r WHERE r.rolname = session_user
  `
  const [auditSession] = await auditDb`
    SELECT session_user::text AS login, current_user::text AS active_role,
      current_database() AS database, inet_server_addr()::text AS server_address,
      inet_server_port() AS server_port,
      current_setting('server_version_num')::integer AS server_version_num
  `
  if (!authSession || !tenantSession || !auditSession) {
    throw new Error('Unable to identify all PostgreSQL login roles.')
  }
  const instanceKey = (session) => `${session.database}|${session.server_address}|${session.server_port}`
  if (instanceKey(authSession) !== instanceKey(tenantSession)
    || instanceKey(authSession) !== instanceKey(auditSession)) {
    throw new Error('Auth, tenant, and catalog-audit connections must target the same PostgreSQL database instance.')
  }
  if (authSession.login === tenantSession.login || authSession.login === auditSession.login
    || tenantSession.login === auditSession.login || authSession.active_role !== authSession.login
    || tenantSession.active_role !== tenantSession.login || auditSession.active_role !== auditSession.login) {
    throw new Error('Runtime URLs must use distinct login roles and must not start under SET ROLE.')
  }
  diagnostics.passPhase(DIAGNOSTIC_PHASE.VERIFIER_CONNECTIONS)
  diagnostics.startPhase(DIAGNOSTIC_PHASE.VERIFIER_MEMBERSHIPS, DIAGNOSTIC_ASSERTION.VERIFIER_ROLE_MEMBERSHIPS)

  const version16OrLater = auditSession.server_version_num >= 160000
  const membershipsFor = async (roleName) => {
    const result = await auditDb.unsafe(`
      WITH RECURSIVE role_paths(role_oid, role_oids, role_names, inherit_path, set_path, admin_path) AS (
        SELECT r.oid, ARRAY[r.oid]::oid[], ARRAY[r.rolname]::text[], true, true, false
        FROM pg_catalog.pg_authid r WHERE r.rolname = $1
        UNION ALL
        SELECT parent.oid,
          path.role_oids || parent.oid,
          path.role_names || parent.rolname,
          path.inherit_path AND (${version16OrLater ? 'm.inherit_option' : 'member_role.rolinherit'}),
          path.set_path AND (${version16OrLater ? 'm.set_option' : 'true'}),
          path.admin_path OR m.admin_option
        FROM role_paths path
        JOIN pg_catalog.pg_auth_members m ON m.member = path.role_oid
        JOIN pg_catalog.pg_authid member_role ON member_role.oid = m.member
        JOIN pg_catalog.pg_authid parent ON parent.oid = m.roleid
        WHERE NOT parent.oid = ANY(path.role_oids)
      )
      SELECT role_names[cardinality(role_names)] AS reachable_role,
        array_to_string(role_names, ' -> ') AS membership_path,
        inherit_path, set_path, admin_path,
        target.rolcanlogin, target.rolsuper, target.rolbypassrls, target.rolinherit,
        target.rolcreaterole, target.rolcreatedb, target.rolreplication
      FROM role_paths path
      JOIN pg_catalog.pg_authid target ON target.oid = path.role_oid
      WHERE cardinality(role_names) > 1
      ORDER BY cardinality(role_names), membership_path
    `, [roleName])
    return result
  }

  const databasePrivileges = await auditDb`
    SELECT has_database_privilege(${authSession.login}, current_database(), 'CREATE') AS auth_can_create,
      has_database_privilege(${tenantSession.login}, current_database(), 'CREATE') AS tenant_can_create
  `
  if (databasePrivileges[0].auth_can_create || databasePrivileges[0].tenant_can_create) {
    throw new Error('Runtime login must not own the database or have database CREATE privilege.')
  }

  const [authLogin] = await auditDb`
    SELECT oid, rolname, rolcanlogin, rolsuper, rolbypassrls, rolinherit,
      rolcreaterole, rolcreatedb, rolreplication
    FROM pg_catalog.pg_authid WHERE rolname = ${authSession.login}
  `
  const [tenantLogin] = await auditDb`
    SELECT oid, rolname, rolcanlogin, rolsuper, rolbypassrls, rolinherit,
      rolcreaterole, rolcreatedb, rolreplication
    FROM pg_catalog.pg_authid WHERE rolname = ${tenantSession.login}
  `
  if (!authLogin || !tenantLogin) throw new Error('Catalog auditor cannot inspect both runtime login roles.')

  const [authGroup] = await auditDb`
    SELECT oid, rolcanlogin, rolsuper, rolbypassrls, rolinherit,
      rolcreaterole, rolcreatedb, rolreplication
    FROM pg_catalog.pg_authid WHERE rolname = 'sultanix_auth_app'
  `
  const [tenantGroup] = await auditDb`
    SELECT oid, rolcanlogin, rolsuper, rolbypassrls, rolinherit,
      rolcreaterole, rolcreatedb, rolreplication
    FROM pg_catalog.pg_authid WHERE rolname = 'sultanix_app'
  `
  const [contextOwnerGroup] = await auditDb`
    SELECT oid, rolcanlogin, rolsuper, rolbypassrls, rolinherit,
      rolcreaterole, rolcreatedb, rolreplication
    FROM pg_catalog.pg_authid WHERE rolname = 'sultanix_context_owner'
  `
  const [migratorGroup] = await auditDb`
    SELECT oid, rolcanlogin, rolsuper, rolbypassrls, rolinherit,
      rolcreaterole, rolcreatedb, rolreplication
    FROM pg_catalog.pg_authid WHERE rolname = 'sultanix_migrator'
  `
  if (!authGroup || !tenantGroup || !migratorGroup || !contextOwnerGroup) {
    throw new Error('Expected auth, tenant, migration, or context-owner role is missing.')
  }

  const incomingMembershipOptions = auditSession.server_version_num >= 160000
    ? 'm.inherit_option, m.set_option'
    : 'NULL::boolean AS inherit_option, NULL::boolean AS set_option'
  const incomingMemberships = await auditDb.unsafe(`
    SELECT granted.rolname AS group_role, member.rolname AS member_role,
      member.rolinherit AS member_rolinherit, member.rolcanlogin, member.rolsuper,
      member.rolbypassrls, member.rolcreaterole, member.rolcreatedb, member.rolreplication,
      m.admin_option, ${incomingMembershipOptions}
    FROM pg_catalog.pg_auth_members m
    JOIN pg_catalog.pg_authid member ON member.oid = m.member
    JOIN pg_catalog.pg_authid granted ON granted.oid = m.roleid
    WHERE granted.rolname IN ('sultanix_app', 'sultanix_auth_app', 'sultanix_context_owner', 'sultanix_migrator')
    ORDER BY granted.rolname, member.rolname
  `)
  const migrationLoginMembers = incomingMemberships.filter((row) => row.group_role === 'sultanix_migrator')
  if (migrationLoginMembers.length !== 1
    || !migrationLoginMembers[0].rolcanlogin || migrationLoginMembers[0].rolsuper
    || migrationLoginMembers[0].rolbypassrls || migrationLoginMembers[0].member_rolinherit
    || migrationLoginMembers[0].rolcreaterole || migrationLoginMembers[0].rolcreatedb
    || migrationLoginMembers[0].rolreplication
    || [authSession.login, tenantSession.login, 'sultanix_app', 'sultanix_auth_app', 'sultanix_context_owner', 'sultanix_migrator']
      .includes(migrationLoginMembers[0].member_role)) {
    throw new Error('sultanix_migrator must have exactly one separate, restricted, NOINHERIT migration LOGIN member.')
  }
  assertIncomingRoleMemberships(incomingMemberships.filter((row) => row.group_role === 'sultanix_auth_app'),
    'sultanix_auth_app', [{ member_role: authSession.login, inherit_option: true, set_option: false }], auditSession.server_version_num)
  assertIncomingRoleMemberships(incomingMemberships.filter((row) => row.group_role === 'sultanix_app'),
    'sultanix_app', [{ member_role: tenantSession.login, inherit_option: true, set_option: false }], auditSession.server_version_num)
  assertIncomingRoleMemberships(incomingMemberships.filter((row) => row.group_role === 'sultanix_context_owner'),
    'sultanix_context_owner', [{ member_role: 'sultanix_migrator', inherit_option: false, set_option: true }], auditSession.server_version_num)
  assertIncomingRoleMemberships(migrationLoginMembers,
    'sultanix_migrator', [{ member_role: migrationLoginMembers[0]?.member_role, inherit_option: false, set_option: true }], auditSession.server_version_num)

  for (const [name, login] of [['auth', authLogin], ['tenant', tenantLogin]]) {
    if (!login.rolcanlogin || login.rolsuper || login.rolbypassrls || !login.rolinherit
      || login.rolcreaterole || login.rolcreatedb || login.rolreplication) {
      throw new Error(`${name} runtime login has unsafe LOGIN/SUPERUSER/BYPASSRLS/INHERIT or role-management attributes.`)
    }
  }
  assertRestrictedRoleAttributes(authGroup, 'sultanix_auth_app')
  assertRestrictedRoleAttributes(tenantGroup, 'sultanix_app')
  assertRestrictedRoleAttributes(migratorGroup, 'sultanix_migrator', { requireNoInherit: true })
  assertRestrictedRoleAttributes(contextOwnerGroup, 'sultanix_context_owner', { requireNoInherit: true })

  const [authMemberships, tenantMemberships, migratorMemberships] = await Promise.all([
    membershipsFor(authSession.login),
    membershipsFor(tenantSession.login),
    membershipsFor('sultanix_migrator'),
  ])
  assertRuntimeMembershipPath(authMemberships, 'sultanix_auth_app', 'Authentication', auditSession.server_version_num)
  assertRuntimeMembershipPath(tenantMemberships, 'sultanix_app', 'Tenant', auditSession.server_version_num)
  if (migratorMemberships.length !== 1
    || migratorMemberships[0].reachable_role !== 'sultanix_context_owner'
    || migratorMemberships[0].admin_path !== false
    || !migratorMemberships[0].set_path || migratorMemberships[0].inherit_path) {
    throw new Error('sultanix_migrator must have exactly one NOINHERIT, SET-eligible, non-admin membership path to sultanix_context_owner.')
  }
  const [authGroupPaths, tenantGroupPaths, contextOwnerPaths, migrationLoginPaths] = await Promise.all([
    membershipsFor('sultanix_auth_app'),
    membershipsFor('sultanix_app'),
    membershipsFor('sultanix_context_owner'),
    membershipsFor(migrationLoginMembers[0].member_role),
  ])
  diagnostics.withAssertion(DIAGNOSTIC_ASSERTION.MIGRATION_LOGIN_PATHS,
    () => assertMigrationLoginMembershipPaths(migrationLoginPaths, migrationLoginMembers[0].member_role))
  assertNoRoleMembershipPaths(authGroupPaths, 'sultanix_auth_app')
  assertNoRoleMembershipPaths(tenantGroupPaths, 'sultanix_app')
  assertNoRoleMembershipPaths(contextOwnerPaths, 'sultanix_context_owner')
  diagnostics.passPhase(DIAGNOSTIC_PHASE.VERIFIER_MEMBERSHIPS)

  diagnostics.startPhase(DIAGNOSTIC_PHASE.VERIFIER_AUTH_CATALOG,
    DIAGNOSTIC_ASSERTION.VERIFIER_AUTH_CATALOG)
  const authSchema = await auditDb`
    SELECT n.nspowner::regrole::text AS owner,
      has_schema_privilege(${authLogin.rolname}, n.oid, 'USAGE') AS can_use,
      has_schema_privilege(${authLogin.rolname}, n.oid, 'CREATE') AS can_create,
      EXISTS (
        SELECT 1 FROM aclexplode(COALESCE(n.nspacl, acldefault('n', n.nspowner))) acl
        WHERE acl.grantee = 0
      ) AS has_public_acl,
      has_schema_privilege(${authLogin.rolname}, 'public', 'CREATE') AS can_create_public,
      has_schema_privilege(${authLogin.rolname}, 'sultanix', 'USAGE') AS can_use_tenant_schema,
      has_schema_privilege(${authLogin.rolname}, 'sultanix', 'CREATE') AS can_create_tenant_schema
    FROM pg_catalog.pg_namespace n WHERE n.nspname = 'auth'
  `
  if (authSchema.length !== 1 || authSchema[0].owner !== 'sultanix_migrator'
    || !authSchema[0].can_use || authSchema[0].can_create || authSchema[0].has_public_acl
    || authSchema[0].can_create_public || authSchema[0].can_use_tenant_schema
    || authSchema[0].can_create_tenant_schema) {
    throw new Error('Auth schema ownership or PUBLIC/runtime schema privileges are unsafe.')
  }

  const authRelations = await auditDb`
    SELECT c.relname, c.relkind::text AS relkind, c.relowner::regrole::text AS owner,
      COALESCE(ix.indisprimary, false) AS is_primary,
      COALESCE(ix.indisunique, false) AS is_unique,
      COALESCE(ix.indisvalid, false) AS is_valid,
      COALESCE(ix.indisready, false) AS is_ready,
      parent.relname AS parent_name,
      c.relrowsecurity, c.relforcerowsecurity,
      CASE WHEN c.relkind IN ('r', 'p') THEN has_table_privilege(${authLogin.rolname}, c.oid, 'SELECT') ELSE false END AS can_select,
      CASE WHEN c.relkind IN ('r', 'p') THEN has_table_privilege(${authLogin.rolname}, c.oid, 'INSERT') ELSE false END AS can_insert,
      CASE WHEN c.relkind IN ('r', 'p') THEN has_table_privilege(${authLogin.rolname}, c.oid, 'UPDATE') ELSE false END AS can_update,
      CASE WHEN c.relkind IN ('r', 'p') THEN has_table_privilege(${authLogin.rolname}, c.oid, 'DELETE') ELSE false END AS can_delete,
      CASE WHEN c.relkind IN ('r', 'p') THEN has_table_privilege(${authLogin.rolname}, c.oid, 'TRUNCATE') ELSE false END AS can_truncate,
      CASE WHEN c.relkind IN ('r', 'p') THEN has_table_privilege(${authLogin.rolname}, c.oid, 'REFERENCES') ELSE false END AS can_reference,
      CASE WHEN c.relkind IN ('r', 'p') THEN has_table_privilege(${authLogin.rolname}, c.oid, 'TRIGGER') ELSE false END AS can_trigger
    FROM pg_catalog.pg_class c
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    LEFT JOIN pg_catalog.pg_index ix ON ix.indexrelid = c.oid
    LEFT JOIN pg_catalog.pg_class parent ON parent.oid = ix.indrelid
    WHERE n.nspname = 'auth'
    ORDER BY c.relkind, c.relname
  `
  assertAuthRelationInventory(authRelations)
  const authTables = authRelations.filter((row) => ['r', 'p'].includes(row.relkind))
  for (const table of authTables) {
    if (!table.relrowsecurity || !table.relforcerowsecurity
      || !table.can_select || !table.can_insert || !table.can_update || !table.can_delete
      || table.can_truncate || table.can_reference || table.can_trigger) {
      throw new Error(`Auth table ${table.relname} has unsafe ownership, RLS, or runtime privileges.`)
    }
  }

  const authTypes = await auditDb`
    SELECT t.typname,
      CASE WHEN t.typrelid <> 0 THEN 'table_row'
        WHEN t.typelem <> 0 THEN 'table_array' ELSE 'unexpected' END AS kind
    FROM pg_catalog.pg_type t
    JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace
    WHERE n.nspname = 'auth' AND t.typtype <> 'p'
    ORDER BY t.typname
  `
  assertAuthTypeInventory(authTypes)
  const authTypeAcls = await auditDb`
    SELECT t.typname, pg_catalog.pg_get_userbyid(acl.grantor) AS grantor,
      CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(acl.grantee) END AS grantee,
      acl.privilege_type, acl.is_grantable
    FROM pg_catalog.pg_type t
    JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace
    CROSS JOIN LATERAL aclexplode(COALESCE(t.typacl, acldefault('T', t.typowner))) acl
    WHERE n.nspname = 'auth' AND acl.grantee <> t.typowner
  `
  if (authTypeAcls.length) throw new Error('Auth table types have unexpected non-owner grants.')

  const unexpectedAuthFunctions = await auditDb`
    SELECT p.proname || '/' || pg_catalog.pg_get_function_identity_arguments(p.oid) AS object_name
    FROM pg_catalog.pg_proc p
    JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
    WHERE n.nspname = 'auth'
  `
  assertNoUnexpectedAuthObjects(unexpectedAuthFunctions, 'function/procedure/aggregate/window function')

  const unexpectedAuthObjects = await auditDb`
    SELECT object_type, object_name FROM (
      SELECT 'operator'::text AS object_type, o.oprname::text AS object_name
      FROM pg_catalog.pg_operator o JOIN pg_catalog.pg_namespace n ON n.oid = o.oprnamespace
      WHERE n.nspname = 'auth'
      UNION ALL
      SELECT 'operator class', o.opcname FROM pg_catalog.pg_opclass o
      JOIN pg_catalog.pg_namespace n ON n.oid = o.opcnamespace WHERE n.nspname = 'auth'
      UNION ALL
      SELECT 'operator family', o.opfname FROM pg_catalog.pg_opfamily o
      JOIN pg_catalog.pg_namespace n ON n.oid = o.opfnamespace WHERE n.nspname = 'auth'
      UNION ALL
      SELECT 'collation', c.collname FROM pg_catalog.pg_collation c
      JOIN pg_catalog.pg_namespace n ON n.oid = c.collnamespace WHERE n.nspname = 'auth'
      UNION ALL
      SELECT 'conversion', c.conname FROM pg_catalog.pg_conversion c
      JOIN pg_catalog.pg_namespace n ON n.oid = c.connamespace WHERE n.nspname = 'auth'
      UNION ALL
      SELECT 'text search configuration', c.cfgname FROM pg_catalog.pg_ts_config c
      JOIN pg_catalog.pg_namespace n ON n.oid = c.cfgnamespace WHERE n.nspname = 'auth'
      UNION ALL
      SELECT 'text search dictionary', d.dictname FROM pg_catalog.pg_ts_dict d
      JOIN pg_catalog.pg_namespace n ON n.oid = d.dictnamespace WHERE n.nspname = 'auth'
      UNION ALL
      SELECT 'text search parser', p.prsname FROM pg_catalog.pg_ts_parser p
      JOIN pg_catalog.pg_namespace n ON n.oid = p.prsnamespace WHERE n.nspname = 'auth'
      UNION ALL
      SELECT 'text search template', t.tmplname FROM pg_catalog.pg_ts_template t
      JOIN pg_catalog.pg_namespace n ON n.oid = t.tmplnamespace WHERE n.nspname = 'auth'
      UNION ALL
      SELECT 'extended statistics', s.stxname FROM pg_catalog.pg_statistic_ext s
      JOIN pg_catalog.pg_namespace n ON n.oid = s.stxnamespace WHERE n.nspname = 'auth'
    ) objects
  `
  assertNoUnexpectedAuthObjects(unexpectedAuthObjects, 'schema object')

  const unexpectedAuthTriggers = await auditDb`
    SELECT t.tgname AS object_name FROM pg_catalog.pg_trigger t
    JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'auth' AND NOT t.tgisinternal
  `
  assertNoUnexpectedAuthObjects(unexpectedAuthTriggers, 'trigger')
  const unexpectedAuthRules = await auditDb`
    SELECT r.rulename AS object_name FROM pg_catalog.pg_rewrite r
    JOIN pg_catalog.pg_class c ON c.oid = r.ev_class
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'auth' AND r.rulename <> '_RETURN'
  `
  assertNoUnexpectedAuthObjects(unexpectedAuthRules, 'rewrite rule')

  const authPolicies = await auditDb`
    SELECT tablename, policyname, permissive, roles, cmd, qual, with_check
    FROM pg_catalog.pg_policies WHERE schemaname = 'auth'
    ORDER BY tablename, policyname
  `
  assertAuthPolicies(authPolicies)

  const authSchemaAcl = await auditDb`
    SELECT pg_catalog.pg_get_userbyid(acl.grantor) AS grantor,
      CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(acl.grantee) END AS grantee,
      acl.privilege_type, acl.is_grantable
    FROM pg_catalog.pg_namespace n
    CROSS JOIN LATERAL aclexplode(COALESCE(n.nspacl, acldefault('n', n.nspowner))) acl
    WHERE n.nspname = 'auth' AND acl.grantee <> n.nspowner
  `
  assertAclEntries(authSchemaAcl, [
    { grantor: 'sultanix_migrator', grantee: 'sultanix_auth_app', privilege_type: 'USAGE', is_grantable: false },
  ], 'auth schema')

  const authTableAcls = await auditDb`
    SELECT c.relname, pg_catalog.pg_get_userbyid(acl.grantor) AS grantor,
      CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(acl.grantee) END AS grantee,
      acl.privilege_type, acl.is_grantable
    FROM pg_catalog.pg_class c
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    CROSS JOIN LATERAL aclexplode(COALESCE(c.relacl, acldefault('r', c.relowner))) acl
    WHERE n.nspname = 'auth' AND c.relkind IN ('r', 'p') AND acl.grantee <> c.relowner
  `
  const expectedAuthDmlAcl = [
    { grantor: 'sultanix_migrator', grantee: 'sultanix_auth_app', privilege_type: 'SELECT', is_grantable: false },
    { grantor: 'sultanix_migrator', grantee: 'sultanix_auth_app', privilege_type: 'INSERT', is_grantable: false },
    { grantor: 'sultanix_migrator', grantee: 'sultanix_auth_app', privilege_type: 'UPDATE', is_grantable: false },
    { grantor: 'sultanix_migrator', grantee: 'sultanix_auth_app', privilege_type: 'DELETE', is_grantable: false },
  ]
  for (const table of AUTH_TABLES) {
    assertAclEntries(authTableAcls.filter((row) => row.relname === table), expectedAuthDmlAcl, `auth.${table}`)
  }
  const futureAuthTableAcl = await auditDb`
    SELECT pg_catalog.pg_get_userbyid(acl.grantor) AS grantor,
      CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(acl.grantee) END AS grantee,
      acl.privilege_type, acl.is_grantable
    FROM pg_catalog.pg_default_acl d
    JOIN pg_catalog.pg_namespace n ON n.oid = d.defaclnamespace
    CROSS JOIN LATERAL aclexplode(d.defaclacl) acl
    WHERE d.defaclrole = 'sultanix_migrator'::regrole
      AND d.defaclobjtype = 'r' AND n.nspname = 'auth'
      AND acl.grantee <> d.defaclrole
  `
  assertAclEntries(futureAuthTableAcl, expectedAuthDmlAcl, 'future auth-table')
  const globalFutureTableAcl = await auditDb`
    WITH owner_role AS (
      SELECT oid FROM pg_catalog.pg_roles WHERE rolname = 'sultanix_migrator'
    )
    SELECT pg_catalog.pg_get_userbyid(acl.grantor) AS grantor,
      CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(acl.grantee) END AS grantee,
      acl.privilege_type, acl.is_grantable
    FROM owner_role
    LEFT JOIN pg_catalog.pg_default_acl d
      ON d.defaclrole = owner_role.oid AND d.defaclobjtype = 'r' AND d.defaclnamespace = 0
    CROSS JOIN LATERAL aclexplode(COALESCE(d.defaclacl, acldefault('r', owner_role.oid))) acl
    WHERE acl.grantee <> owner_role.oid
  `
  assertAclEntries(globalFutureTableAcl, [], 'global future-table')

  if (auditSession.server_version_num >= 170000) {
    const maintenanceGrants = await auditDb`
      SELECT c.relname FROM pg_catalog.pg_class c
      JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
      WHERE n.nspname IN ('auth', 'public', 'sultanix')
        AND c.relkind IN ('r', 'p')
        AND has_table_privilege(${authLogin.rolname}, c.oid, 'MAINTAIN')
    `
    if (maintenanceGrants.length) throw new Error('Auth login has unexpected MAINTAIN privileges.')
  }

  const authSequencePrivileges = await auditDb`
    SELECT n.nspname, c.relname
    FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    WHERE c.relkind = 'S' AND n.nspname IN ('auth', 'public', 'sultanix')
      AND (
        has_sequence_privilege(${authLogin.rolname}, c.oid, 'USAGE')
        OR has_sequence_privilege(${authLogin.rolname}, c.oid, 'SELECT')
        OR has_sequence_privilege(${authLogin.rolname}, c.oid, 'UPDATE')
      )
  `
  if (authSequencePrivileges.length) throw new Error('Auth login has unexpected sequence privileges.')

  const publicAuthFunctionExecute = await auditDb`
    SELECT p.proname
    FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
    CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) acl
    WHERE n.nspname = 'auth' AND acl.grantee = 0 AND acl.privilege_type = 'EXECUTE'
  `
  if (publicAuthFunctionExecute.length) throw new Error('PUBLIC can execute one or more auth-schema functions.')
  const futureFunctionPublicGrants = await auditDb`
    WITH owner_role AS (
      SELECT oid FROM pg_catalog.pg_roles WHERE rolname = 'sultanix_migrator'
    ), defaults AS (
      SELECT 'global'::text AS scope, acl.grantee, acl.privilege_type, acl.is_grantable, owner_role.oid AS owner_oid
      FROM owner_role
      LEFT JOIN pg_catalog.pg_default_acl d
        ON d.defaclrole = owner_role.oid AND d.defaclobjtype = 'f' AND d.defaclnamespace = 0
      CROSS JOIN LATERAL aclexplode(COALESCE(d.defaclacl, acldefault('f', owner_role.oid))) acl
      UNION ALL
      SELECT 'auth'::text AS scope, acl.grantee, acl.privilege_type, acl.is_grantable, owner_role.oid AS owner_oid
      FROM owner_role
      JOIN pg_catalog.pg_namespace n ON n.nspname = 'auth'
      JOIN pg_catalog.pg_default_acl d
        ON d.defaclrole = owner_role.oid AND d.defaclobjtype = 'f' AND d.defaclnamespace = n.oid
      CROSS JOIN LATERAL aclexplode(d.defaclacl) acl
    )
    SELECT scope, CASE WHEN grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(grantee) END AS grantee,
      privilege_type, is_grantable
    FROM defaults
    WHERE grantee <> owner_oid
  `
  if (futureFunctionPublicGrants.length) {
    throw new Error('Future migrator function defaults include PUBLIC or other non-owner EXECUTE grants.')
  }
  const authFunctionPrivileges = await auditDb`
    SELECT p.proname FROM pg_catalog.pg_proc p
    JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
    WHERE n.nspname = 'auth'
      AND has_function_privilege(${authLogin.rolname}, p.oid, 'EXECUTE')
  `
  if (authFunctionPrivileges.length) throw new Error('Auth login has unreviewed privileges on auth-schema functions.')

  const tenantTablePrivileges = await auditDb`
    SELECT n.nspname, c.relname
    FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname IN ('public', 'sultanix') AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
      AND (
        has_table_privilege(${authLogin.rolname}, c.oid, 'SELECT')
        OR has_table_privilege(${authLogin.rolname}, c.oid, 'INSERT')
        OR has_table_privilege(${authLogin.rolname}, c.oid, 'UPDATE')
        OR has_table_privilege(${authLogin.rolname}, c.oid, 'DELETE')
        OR has_table_privilege(${authLogin.rolname}, c.oid, 'TRUNCATE')
        OR has_table_privilege(${authLogin.rolname}, c.oid, 'REFERENCES')
        OR has_table_privilege(${authLogin.rolname}, c.oid, 'TRIGGER')
      )
  `
  if (tenantTablePrivileges.length) throw new Error('Auth login has one or more tenant-schema table privileges.')

  const tenantAuthPrivileges = await auditDb`
    SELECT has_schema_privilege(${tenantLogin.rolname}, 'auth', 'USAGE') AS schema_usage,
      has_schema_privilege(${tenantLogin.rolname}, 'auth', 'CREATE') AS schema_create,
      EXISTS (
        SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'auth' AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
          AND (
            has_table_privilege(${tenantLogin.rolname}, c.oid, 'SELECT')
            OR has_table_privilege(${tenantLogin.rolname}, c.oid, 'INSERT')
            OR has_table_privilege(${tenantLogin.rolname}, c.oid, 'UPDATE')
            OR has_table_privilege(${tenantLogin.rolname}, c.oid, 'DELETE')
            OR has_table_privilege(${tenantLogin.rolname}, c.oid, 'TRUNCATE')
            OR has_table_privilege(${tenantLogin.rolname}, c.oid, 'REFERENCES')
            OR has_table_privilege(${tenantLogin.rolname}, c.oid, 'TRIGGER')
          )
      ) AS table_access,
      EXISTS (
        SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'auth' AND c.relkind = 'S'
          AND (
            has_sequence_privilege(${tenantLogin.rolname}, c.oid, 'USAGE')
            OR has_sequence_privilege(${tenantLogin.rolname}, c.oid, 'SELECT')
            OR has_sequence_privilege(${tenantLogin.rolname}, c.oid, 'UPDATE')
          )
      ) AS sequence_access,
      EXISTS (
        SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = 'auth'
          AND has_function_privilege(${tenantLogin.rolname}, p.oid, 'EXECUTE')
      ) AS function_access
  `
  if (tenantAuthPrivileges[0].schema_usage || tenantAuthPrivileges[0].schema_create
    || tenantAuthPrivileges[0].table_access || tenantAuthPrivileges[0].sequence_access
    || tenantAuthPrivileges[0].function_access) {
    throw new Error('Tenant runtime login has access to the auth schema or its objects.')
  }

  diagnostics.passPhase(DIAGNOSTIC_PHASE.VERIFIER_AUTH_CATALOG)
  diagnostics.startPhase(DIAGNOSTIC_PHASE.VERIFIER_TENANT_CATALOG,
    DIAGNOSTIC_ASSERTION.VERIFIER_TENANT_CATALOG)
  const tenantSchemas = await auditDb`
    SELECT 'schema'::text AS object_kind, n.nspname AS object_name, n.nspowner::regrole::text AS owner,
      has_schema_privilege(${tenantLogin.rolname}, n.oid, 'USAGE') AS login_usage,
      has_schema_privilege('sultanix_app', n.oid, 'USAGE') AS group_usage,
      has_schema_privilege(${tenantLogin.rolname}, n.oid, 'CREATE') AS login_create,
      has_schema_privilege('sultanix_app', n.oid, 'CREATE') AS group_create,
      ARRAY(SELECT acl.privilege_type::text FROM aclexplode(COALESCE(n.nspacl, acldefault('n', n.nspowner))) acl
        WHERE acl.grantee = ${tenantLogin.oid} ORDER BY acl.privilege_type) AS direct_login_acl,
      ARRAY(SELECT acl.privilege_type::text FROM aclexplode(COALESCE(n.nspacl, acldefault('n', n.nspowner))) acl
        WHERE acl.grantee <> n.nspowner AND acl.is_grantable ORDER BY acl.privilege_type) AS grantable_acl,
      ARRAY(SELECT acl.privilege_type::text FROM aclexplode(COALESCE(n.nspacl, acldefault('n', n.nspowner))) acl
        WHERE acl.grantee = 0 ORDER BY acl.privilege_type) AS public_acl
    FROM pg_catalog.pg_namespace n WHERE n.nspname IN ('public', 'sultanix')
  `

  const tenantRelations = await auditDb`
    SELECT 'relation'::text AS object_kind, pg_catalog.format('%I.%I', n.nspname, c.relname) AS object_name,
      c.relkind::text AS relkind, c.relrowsecurity, c.relforcerowsecurity,
      c.relowner::regrole::text AS owner,
      ARRAY(SELECT p.privilege_name FROM unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', 'REFERENCES', 'TRIGGER']::text[]) p(privilege_name)
        WHERE has_table_privilege(${tenantLogin.rolname}, c.oid, p.privilege_name) ORDER BY p.privilege_name) AS login_privileges,
      ARRAY(SELECT p.privilege_name FROM unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', 'REFERENCES', 'TRIGGER']::text[]) p(privilege_name)
        WHERE has_table_privilege('sultanix_app', c.oid, p.privilege_name) ORDER BY p.privilege_name) AS group_privileges,
      ARRAY(SELECT acl.privilege_type::text FROM aclexplode(COALESCE(c.relacl, acldefault('r', c.relowner))) acl
        WHERE acl.grantee = ${tenantLogin.oid} ORDER BY acl.privilege_type) AS direct_login_acl,
      ARRAY(SELECT pg_catalog.format('%s:%s', pg_catalog.pg_get_userbyid(acl.grantee), acl.privilege_type)
        FROM aclexplode(COALESCE(c.relacl, acldefault('r', c.relowner))) acl
        WHERE acl.grantee <> c.relowner AND acl.is_grantable ORDER BY 1) AS grantable_acl,
      ARRAY(SELECT acl.privilege_type::text FROM aclexplode(COALESCE(c.relacl, acldefault('r', c.relowner))) acl
        WHERE acl.grantee = 0 ORDER BY acl.privilege_type) AS public_acl
    FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname IN ('public', 'sultanix') AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
    ORDER BY n.nspname, c.relname
  `

  const tenantSequences = await auditDb`
    SELECT 'sequence'::text AS object_kind, pg_catalog.format('%I.%I', n.nspname, c.relname) AS object_name,
      c.relowner::regrole::text AS owner,
      ARRAY(SELECT p.privilege_name FROM unnest(ARRAY['USAGE', 'SELECT', 'UPDATE']::text[]) p(privilege_name)
        WHERE has_sequence_privilege(${tenantLogin.rolname}, c.oid, p.privilege_name) ORDER BY p.privilege_name) AS login_privileges,
      ARRAY(SELECT p.privilege_name FROM unnest(ARRAY['USAGE', 'SELECT', 'UPDATE']::text[]) p(privilege_name)
        WHERE has_sequence_privilege('sultanix_app', c.oid, p.privilege_name) ORDER BY p.privilege_name) AS group_privileges,
      ARRAY(SELECT acl.privilege_type::text FROM aclexplode(COALESCE(c.relacl, acldefault('S', c.relowner))) acl
        WHERE acl.grantee = ${tenantLogin.oid} ORDER BY acl.privilege_type) AS direct_login_acl,
      ARRAY(SELECT pg_catalog.format('%s:%s', pg_catalog.pg_get_userbyid(acl.grantee), acl.privilege_type)
        FROM aclexplode(COALESCE(c.relacl, acldefault('S', c.relowner))) acl
        WHERE acl.grantee <> c.relowner AND acl.is_grantable ORDER BY 1) AS grantable_acl,
      ARRAY(SELECT acl.privilege_type::text FROM aclexplode(COALESCE(c.relacl, acldefault('S', c.relowner))) acl
        WHERE acl.grantee = 0 ORDER BY acl.privilege_type) AS public_acl
    FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname IN ('public', 'sultanix') AND c.relkind = 'S'
    ORDER BY n.nspname, c.relname
  `

  // pg_get_function_identity_arguments returns the catalog identity signature
  // (argument types only); auth-catalog-contract uses that same representation.
  const tenantFunctions = await auditDb`
    SELECT 'function'::text AS object_kind,
      pg_catalog.format('%I.%I(%s)', n.nspname, p.proname,
        pg_catalog.pg_get_function_identity_arguments(p.oid)) AS object_name,
      p.proowner::regrole::text AS owner, p.prosecdef AS security_definer,
      has_function_privilege(${tenantLogin.rolname}, p.oid, 'EXECUTE') AS login_execute,
      has_function_privilege('sultanix_app', p.oid, 'EXECUTE') AS group_execute,
      ARRAY(SELECT acl.privilege_type::text FROM aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) acl
        WHERE acl.grantee = ${tenantLogin.oid} ORDER BY acl.privilege_type) AS direct_login_acl,
      ARRAY(SELECT pg_catalog.format('%s:%s', pg_catalog.pg_get_userbyid(acl.grantee), acl.privilege_type)
        FROM aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) acl
        WHERE acl.grantee <> p.proowner AND acl.is_grantable ORDER BY 1) AS grantable_acl,
      ARRAY(SELECT pg_catalog.format('%s|%s|%s', pg_catalog.pg_get_userbyid(acl.grantor),
          acl.privilege_type, acl.is_grantable::text)
        FROM aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) acl
        WHERE acl.grantee = ${tenantGroup.oid} ORDER BY 1) AS group_acl,
      ARRAY(SELECT pg_catalog.format('%I.%I(%s)|%s|%s|%s|%s', n.nspname, p.proname,
          pg_catalog.pg_get_function_identity_arguments(p.oid),
          CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(acl.grantee) END,
          pg_catalog.pg_get_userbyid(acl.grantor), acl.privilege_type, acl.is_grantable::text)
        FROM aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) acl
        WHERE p.prosecdef AND acl.grantee <> p.proowner ORDER BY 1) AS security_definer_acl,
      EXISTS (SELECT 1 FROM aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) acl
        WHERE acl.grantee = 0 AND acl.privilege_type = 'EXECUTE') AS public_execute
    FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
    WHERE n.nspname IN ('public', 'sultanix')
    ORDER BY n.nspname, p.proname, p.oid
  `

  const tenantOtherOwnerships = await auditDb`
    SELECT pg_catalog.format('%I.%I', n.nspname, t.typname) AS object_name,
      t.typowner::regrole::text AS owner
    FROM pg_catalog.pg_type t JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace
    WHERE n.nspname IN ('public', 'sultanix')
      AND t.typowner IN (${tenantLogin.oid}, ${tenantGroup.oid})
    UNION ALL
    SELECT pg_catalog.format('%I.%I', n.nspname, e.extname), e.extowner::regrole::text
    FROM pg_catalog.pg_extension e JOIN pg_catalog.pg_namespace n ON n.oid = e.extnamespace
    WHERE n.nspname IN ('public', 'sultanix')
      AND e.extowner IN (${tenantLogin.oid}, ${tenantGroup.oid})
  `
  assertTenantRuntimeCatalog({
    schemas: tenantSchemas,
    relations: tenantRelations,
    sequences: tenantSequences,
    functions: tenantFunctions,
    otherOwnerships: tenantOtherOwnerships,
  }, tenantLogin.rolname, 'sultanix_app')
  assertTenantRelationSecurity(tenantRelations)
  const tenantPolicies = await auditDb`
    SELECT schemaname, tablename, policyname, permissive, roles, cmd, qual, with_check
    FROM pg_catalog.pg_policies WHERE schemaname IN ('public', 'sultanix')
    ORDER BY schemaname, tablename, policyname
  `
  assertTenantPolicyCatalog(tenantPolicies)
  assertTenantSecurityDefinerOwnership(tenantFunctions)

  const privilegedFunctions = await auditDb`
    SELECT n.nspname, p.proname
    FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
    WHERE n.nspname IN ('public', 'sultanix')
      AND (n.nspname = 'sultanix' OR p.prosecdef)
      AND has_function_privilege(${authLogin.rolname}, p.oid, 'EXECUTE')
  `
  if (privilegedFunctions.length) throw new Error('Auth login can execute one or more tenant-schema functions.')

  diagnostics.passPhase(DIAGNOSTIC_PHASE.VERIFIER_TENANT_CATALOG)
  console.info('PASS: Runtime-role catalog, ownership, ACL, RLS, policy, and function checks completed.')
} catch (error) {
  diagnostics.fail(error, DIAGNOSTIC_ASSERTION.UNCLASSIFIED)
  process.exitCode = 1
} finally {
  await Promise.all(connections.map((sql) => sql.end({ timeout: 5 }).catch(() => undefined)))
}
