/**
 * Inspect privileges available to session_user before SET ROLE. Keep this SQL
 * separate so the same catalog audit can be exercised against synthetic PGlite.
 */
export const MIGRATION_LOGIN_AUDIT_SQL = `
  SELECT session_user::text AS login, current_user::text AS active_role,
    d.datdba = r.oid AS owns_database,
    pg_catalog.has_database_privilege(r.oid, d.oid, 'CREATE') AS database_create,
    EXISTS (
      SELECT 1 FROM pg_catalog.aclexplode(COALESCE(d.datacl, pg_catalog.acldefault('d', d.datdba))) acl
      WHERE acl.grantee IN (0, r.oid) AND acl.privilege_type = 'CREATE'
    ) AS database_direct_create,
    ARRAY(
      SELECT pg_catalog.format('%s:%s:%s',
        CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(acl.grantee) END,
        acl.privilege_type, acl.is_grantable::text)
      FROM pg_catalog.aclexplode(COALESCE(d.datacl, pg_catalog.acldefault('d', d.datdba))) acl
      WHERE acl.grantee IN (0, r.oid)
      ORDER BY acl.grantee, acl.privilege_type
    ) AS database_acl,
    ARRAY(
      SELECT n.nspname FROM pg_catalog.pg_namespace n
      WHERE n.nspname IN ('public', 'sultanix', 'auth', 'drizzle') AND n.nspowner = r.oid
      ORDER BY n.nspname
    ) AS owned_schemas,
    ARRAY(
      SELECT n.nspname FROM pg_catalog.pg_namespace n
      WHERE pg_catalog.has_schema_privilege(r.oid, n.oid, 'CREATE')
      ORDER BY n.nspname
    ) AS schemas_with_create,
    ARRAY(
      SELECT n.nspname FROM pg_catalog.pg_namespace n
      WHERE pg_catalog.has_schema_privilege(r.oid, n.oid, 'USAGE')
      ORDER BY n.nspname
    ) AS schemas_with_usage,
    ARRAY(
      SELECT pg_catalog.format('%s:%s:%s', n.nspname,
        CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(acl.grantee) END,
        acl.privilege_type)
      FROM pg_catalog.pg_namespace n
      CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(n.nspacl, pg_catalog.acldefault('n', n.nspowner))) acl
      WHERE n.nspname IN ('public', 'sultanix', 'auth', 'drizzle')
        AND acl.grantee IN (0, r.oid)
      ORDER BY n.nspname, acl.grantee, acl.privilege_type
    ) AS direct_schema_privileges,
    ARRAY(
      SELECT DISTINCT n.nspname
      FROM pg_catalog.pg_namespace n
      CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(n.nspacl, pg_catalog.acldefault('n', n.nspowner))) acl
      WHERE n.nspname IN ('public', 'sultanix', 'auth', 'drizzle')
        AND acl.grantee IN (0, r.oid) AND acl.privilege_type = 'CREATE'
      ORDER BY n.nspname
    ) AS direct_schema_create,
    ARRAY(
      SELECT object_name FROM (
        SELECT pg_catalog.format('%I.%I', n.nspname, c.relname) AS object_name
        FROM pg_catalog.pg_class c
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname IN ('public', 'sultanix', 'auth', 'drizzle') AND c.relowner = r.oid
        UNION ALL
        SELECT pg_catalog.format('%I.%I', n.nspname, p.proname)
        FROM pg_catalog.pg_proc p
        JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname IN ('public', 'sultanix', 'auth', 'drizzle') AND p.proowner = r.oid
        UNION ALL
        SELECT pg_catalog.format('%I.%I', n.nspname, t.typname)
        FROM pg_catalog.pg_type t
        JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace
        WHERE n.nspname IN ('public', 'sultanix', 'auth', 'drizzle')
          AND t.typowner = r.oid AND t.typtype <> 'p'
        UNION ALL
        SELECT pg_catalog.format('%I.%I', n.nspname, e.extname)
        FROM pg_catalog.pg_extension e
        JOIN pg_catalog.pg_namespace n ON n.oid = e.extnamespace
        WHERE n.nspname IN ('public', 'sultanix', 'auth', 'drizzle') AND e.extowner = r.oid
      ) owned ORDER BY object_name
    ) AS owned_objects,
    ARRAY(
      SELECT pg_catalog.format('%I.%I:%s', n.nspname, c.relname, privilege_name)
      FROM pg_catalog.pg_class c
      JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
      CROSS JOIN unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', 'REFERENCES', 'TRIGGER']) privilege_name
      WHERE n.nspname IN ('public', 'sultanix', 'auth', 'drizzle')
        AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
        AND pg_catalog.has_table_privilege(r.oid, c.oid, privilege_name)
      ORDER BY n.nspname, c.relname, privilege_name
    ) AS objects_with_relation_privileges,
    ARRAY(
      SELECT pg_catalog.format('%I.%I:%s', n.nspname, c.relname, acl.privilege_type)
      FROM pg_catalog.pg_class c
      JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
      CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(c.relacl, pg_catalog.acldefault('r', c.relowner))) acl
      WHERE n.nspname IN ('public', 'sultanix', 'auth', 'drizzle')
        AND c.relkind IN ('r', 'p', 'v', 'm', 'f') AND acl.grantee = r.oid
      ORDER BY n.nspname, c.relname, acl.privilege_type
    ) AS direct_relation_acl,
    ARRAY(
      SELECT pg_catalog.format('%I.%I', n.nspname, c.relname)
      FROM pg_catalog.pg_class c
      JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
      WHERE n.nspname IN ('public', 'sultanix', 'auth', 'drizzle')
        AND c.relkind = 'S'
        AND (pg_catalog.has_sequence_privilege(r.oid, c.oid, 'USAGE')
          OR pg_catalog.has_sequence_privilege(r.oid, c.oid, 'SELECT')
          OR pg_catalog.has_sequence_privilege(r.oid, c.oid, 'UPDATE'))
      ORDER BY n.nspname, c.relname
    ) AS sequences_with_privileges,
    ARRAY(
      SELECT pg_catalog.format('%I.%I:%s', n.nspname, c.relname, acl.privilege_type)
      FROM pg_catalog.pg_class c
      JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
      CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(c.relacl, pg_catalog.acldefault('S', c.relowner))) acl
      WHERE n.nspname IN ('public', 'sultanix', 'auth', 'drizzle')
        AND c.relkind = 'S' AND acl.grantee = r.oid
      ORDER BY n.nspname, c.relname, acl.privilege_type
    ) AS direct_sequence_acl,
    ARRAY(
      SELECT pg_catalog.format('%I.%I(%s):%s', n.nspname, p.proname,
        pg_catalog.pg_get_function_identity_arguments(p.oid), acl.privilege_type)
      FROM pg_catalog.pg_proc p
      JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
      CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))) acl
      WHERE n.nspname IN ('public', 'sultanix', 'auth', 'drizzle')
        AND acl.grantee = r.oid AND acl.privilege_type = 'EXECUTE'
      ORDER BY n.nspname, p.proname, p.oid
    ) AS direct_function_acl,
    ARRAY(
      SELECT pg_catalog.format('%I.%I(%s)', n.nspname, p.proname, pg_catalog.pg_get_function_identity_arguments(p.oid))
      FROM pg_catalog.pg_proc p
      JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
      WHERE n.nspname IN ('public', 'sultanix', 'auth', 'drizzle')
        AND p.prosecdef
        AND pg_catalog.has_function_privilege(r.oid, p.oid, 'EXECUTE')
      ORDER BY n.nspname, p.proname, p.oid
    ) AS security_definer_functions_with_execute,
    ARRAY(
      SELECT object_name FROM (
        SELECT pg_catalog.format('%I.%I:%s', n.nspname, c.relname, acl.privilege_type) AS object_name
        FROM pg_catalog.pg_class c
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(c.relacl, pg_catalog.acldefault((CASE WHEN c.relkind = 'S' THEN 'S' ELSE 'r' END)::"char", c.relowner))) acl
        WHERE n.nspname IN ('public', 'sultanix', 'auth', 'drizzle')
          AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')
          AND acl.grantee IN (0, r.oid) AND acl.is_grantable
        UNION ALL
        SELECT pg_catalog.format('%I.%I:%s', n.nspname, p.proname, acl.privilege_type)
        FROM pg_catalog.pg_proc p
        JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
        CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))) acl
        WHERE n.nspname IN ('public', 'sultanix', 'auth', 'drizzle')
          AND acl.grantee IN (0, r.oid) AND acl.is_grantable
        UNION ALL
        SELECT pg_catalog.format('%I:%s', n.nspname, acl.privilege_type)
        FROM pg_catalog.pg_namespace n
        CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(n.nspacl, pg_catalog.acldefault('n', n.nspowner))) acl
        WHERE n.nspname IN ('public', 'sultanix', 'auth', 'drizzle')
          AND acl.grantee IN (0, r.oid) AND acl.is_grantable
      ) grants ORDER BY object_name
    ) AS dangerous_grant_options,
    ARRAY(
      SELECT pg_catalog.format('%I.%I', n.nspname, c.relname)
      FROM pg_catalog.pg_class c
      JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
      WHERE n.nspname IN ('public', 'sultanix', 'auth', 'drizzle')
        AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
        AND pg_catalog.has_table_privilege(r.oid, c.oid, 'TRIGGER')
      ORDER BY n.nspname, c.relname
    ) AS objects_with_ddl_privileges
  FROM pg_catalog.pg_roles r
  CROSS JOIN pg_catalog.pg_database d
  WHERE r.rolname = session_user AND d.datname = current_database()
`
