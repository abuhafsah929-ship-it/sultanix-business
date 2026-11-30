-- Runtime groups are DBA-provisioned. Auth has an independent NOLOGIN group and pool.
DO $auth_roles$
BEGIN
  IF current_user <> 'sultanix_migrator' THEN
    RAISE EXCEPTION 'Apply migrations only after SET ROLE sultanix_migrator';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'sultanix_app')
     OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'sultanix_context_owner')
     OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'sultanix_migrator')
     OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'sultanix_auth_app') THEN
    RAISE EXCEPTION 'Provision the tenant and auth NOLOGIN groups before applying the Better Auth migration';
  END IF;
  IF EXISTS (
    SELECT 1 FROM pg_catalog.pg_roles
    WHERE rolname IN ('sultanix_auth_app', 'sultanix_app', 'sultanix_context_owner', 'sultanix_migrator')
      AND (rolsuper OR rolbypassrls OR rolcanlogin OR rolcreaterole OR rolcreatedb OR rolreplication)
  ) THEN
    RAISE EXCEPTION 'protected runtime, owner, and migrator groups must be NOLOGIN/NOSUPERUSER/NOBYPASSRLS and lack role-management/replication attributes';
  END IF;
  IF EXISTS (
    SELECT 1 FROM pg_catalog.pg_roles
    WHERE rolname IN ('sultanix_migrator', 'sultanix_context_owner') AND rolinherit
  ) THEN
    RAISE EXCEPTION 'sultanix_migrator and sultanix_context_owner must be NOINHERIT; elevated privileges require explicit SET ROLE';
  END IF;
  IF pg_catalog.pg_has_role('sultanix_auth_app', 'sultanix_app', 'MEMBER')
     OR pg_catalog.pg_has_role('sultanix_auth_app', 'sultanix_context_owner', 'MEMBER')
     OR pg_catalog.pg_has_role('sultanix_auth_app', 'sultanix_migrator', 'MEMBER')
     OR pg_catalog.pg_has_role('sultanix_app', 'sultanix_auth_app', 'MEMBER') THEN
    RAISE EXCEPTION 'Auth and tenant runtime groups must not inherit each other or privileged roles';
  END IF;
END;
$auth_roles$;
--> statement-breakpoint
CREATE SCHEMA "auth";
--> statement-breakpoint
CREATE TABLE "auth"."account" (
	"id" text PRIMARY KEY NOT NULL,
	"accountId" text NOT NULL,
	"providerId" text NOT NULL,
	"userId" text NOT NULL,
	"accessToken" text,
	"refreshToken" text,
	"idToken" text,
	"accessTokenExpiresAt" timestamp with time zone,
	"refreshTokenExpiresAt" timestamp with time zone,
	"scope" text,
	"password" text,
	"createdAt" timestamp with time zone DEFAULT now() NOT NULL,
	"updatedAt" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
ALTER TABLE "auth"."account" ENABLE ROW LEVEL SECURITY;--> statement-breakpoint
CREATE TABLE "auth"."rateLimit" (
	"id" text PRIMARY KEY NOT NULL,
	"key" text NOT NULL,
	"count" integer NOT NULL,
	"lastRequest" bigint NOT NULL
);
--> statement-breakpoint
ALTER TABLE "auth"."rateLimit" ENABLE ROW LEVEL SECURITY;--> statement-breakpoint
CREATE TABLE "auth"."session" (
	"id" text PRIMARY KEY NOT NULL,
	"expiresAt" timestamp with time zone NOT NULL,
	"token" text NOT NULL,
	"createdAt" timestamp with time zone DEFAULT now() NOT NULL,
	"updatedAt" timestamp with time zone DEFAULT now() NOT NULL,
	"ipAddress" text,
	"userAgent" text,
	"userId" text NOT NULL
);
--> statement-breakpoint
ALTER TABLE "auth"."session" ENABLE ROW LEVEL SECURITY;--> statement-breakpoint
CREATE TABLE "auth"."user" (
	"id" text PRIMARY KEY NOT NULL,
	"name" text NOT NULL,
	"email" text NOT NULL,
	"emailVerified" boolean DEFAULT false NOT NULL,
	"image" text,
	"createdAt" timestamp with time zone DEFAULT now() NOT NULL,
	"updatedAt" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
ALTER TABLE "auth"."user" ENABLE ROW LEVEL SECURITY;--> statement-breakpoint
CREATE TABLE "auth"."verification" (
	"id" text PRIMARY KEY NOT NULL,
	"identifier" text NOT NULL,
	"value" text NOT NULL,
	"expiresAt" timestamp with time zone NOT NULL,
	"createdAt" timestamp with time zone DEFAULT now() NOT NULL,
	"updatedAt" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
ALTER TABLE "auth"."verification" ENABLE ROW LEVEL SECURITY;--> statement-breakpoint
ALTER TABLE "auth"."account" ADD CONSTRAINT "account_userId_user_id_fk" FOREIGN KEY ("userId") REFERENCES "auth"."user"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "auth"."session" ADD CONSTRAINT "session_userId_user_id_fk" FOREIGN KEY ("userId") REFERENCES "auth"."user"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "auth_account_user_id_idx" ON "auth"."account" USING btree ("userId");--> statement-breakpoint
CREATE UNIQUE INDEX "auth_rate_limit_key_uidx" ON "auth"."rateLimit" USING btree ("key");--> statement-breakpoint
CREATE UNIQUE INDEX "auth_session_token_uidx" ON "auth"."session" USING btree ("token");--> statement-breakpoint
CREATE INDEX "auth_session_user_id_idx" ON "auth"."session" USING btree ("userId");--> statement-breakpoint
CREATE UNIQUE INDEX "auth_user_email_uidx" ON "auth"."user" USING btree ("email");--> statement-breakpoint
CREATE INDEX "auth_verification_identifier_idx" ON "auth"."verification" USING btree ("identifier");--> statement-breakpoint
ALTER SCHEMA auth OWNER TO sultanix_migrator;
--> statement-breakpoint
ALTER TABLE auth."user" OWNER TO sultanix_migrator;
--> statement-breakpoint
ALTER TABLE auth.account OWNER TO sultanix_migrator;
--> statement-breakpoint
ALTER TABLE auth.session OWNER TO sultanix_migrator;
--> statement-breakpoint
ALTER TABLE auth.verification OWNER TO sultanix_migrator;
--> statement-breakpoint
ALTER TABLE auth."rateLimit" OWNER TO sultanix_migrator;
--> statement-breakpoint
-- Remove ambient/default access; grant only the auth service the isolated auth schema.
REVOKE ALL ON SCHEMA auth FROM PUBLIC, sultanix_app, sultanix_context_owner;
--> statement-breakpoint
GRANT USAGE ON SCHEMA auth TO sultanix_auth_app;
--> statement-breakpoint
REVOKE ALL ON ALL TABLES IN SCHEMA auth FROM PUBLIC, sultanix_app, sultanix_context_owner;
--> statement-breakpoint
REVOKE ALL ON ALL SEQUENCES IN SCHEMA auth FROM PUBLIC, sultanix_auth_app, sultanix_app, sultanix_context_owner;
--> statement-breakpoint
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM sultanix_auth_app;
--> statement-breakpoint
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM sultanix_auth_app;
--> statement-breakpoint
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA auth TO sultanix_auth_app;
--> statement-breakpoint
-- Auth rows are global to the authentication service, not tenant rows. Forced RLS
-- requires the dedicated auth group policy while preventing accidental owner bypass.
ALTER TABLE auth."user" FORCE ROW LEVEL SECURITY;
--> statement-breakpoint
ALTER TABLE auth.account FORCE ROW LEVEL SECURITY;
--> statement-breakpoint
ALTER TABLE auth.session FORCE ROW LEVEL SECURITY;
--> statement-breakpoint
ALTER TABLE auth.verification FORCE ROW LEVEL SECURITY;
--> statement-breakpoint
ALTER TABLE auth."rateLimit" FORCE ROW LEVEL SECURITY;
--> statement-breakpoint
CREATE POLICY auth_user_service_access ON auth."user"
  FOR ALL TO sultanix_auth_app USING (true) WITH CHECK (true);
--> statement-breakpoint
CREATE POLICY auth_account_service_access ON auth.account
  FOR ALL TO sultanix_auth_app USING (true) WITH CHECK (true);
--> statement-breakpoint
CREATE POLICY auth_session_service_access ON auth.session
  FOR ALL TO sultanix_auth_app USING (true) WITH CHECK (true);
--> statement-breakpoint
CREATE POLICY auth_verification_service_access ON auth.verification
  FOR ALL TO sultanix_auth_app USING (true) WITH CHECK (true);
--> statement-breakpoint
CREATE POLICY auth_rate_limit_service_access ON auth."rateLimit"
  FOR ALL TO sultanix_auth_app USING (true) WITH CHECK (true);
--> statement-breakpoint
-- Global revokes prevent prior/global defaults from leaking privileges into
-- future objects; auth-scoped DML is then added only for the auth group.
ALTER DEFAULT PRIVILEGES FOR ROLE sultanix_migrator
  REVOKE ALL ON TABLES FROM PUBLIC, sultanix_auth_app, sultanix_app, sultanix_context_owner;
--> statement-breakpoint
ALTER DEFAULT PRIVILEGES FOR ROLE sultanix_migrator IN SCHEMA auth
  REVOKE ALL ON TABLES FROM PUBLIC, sultanix_auth_app, sultanix_app, sultanix_context_owner;
--> statement-breakpoint
ALTER DEFAULT PRIVILEGES FOR ROLE sultanix_migrator IN SCHEMA auth
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO sultanix_auth_app;
--> statement-breakpoint
-- Global revoke is required: PostgreSQL schema-specific default REVOKE does
-- not override a global grant. Future functions receive no runtime-group or
-- PUBLIC EXECUTE grants unless a later migration deliberately grants them.
ALTER DEFAULT PRIVILEGES FOR ROLE sultanix_migrator
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC, sultanix_auth_app, sultanix_app, sultanix_context_owner;
--> statement-breakpoint
ALTER DEFAULT PRIVILEGES FOR ROLE sultanix_migrator IN SCHEMA auth
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC, sultanix_auth_app, sultanix_app, sultanix_context_owner;
--> statement-breakpoint
DO $auth_postcondition$
DECLARE
  auth_owner text;
  migrator_oid oid;
  auth_app_oid oid;
  auth_schema_oid oid;
  table_names text[];
  index_map text[];
  unique_index_map text[];
  schema_acl_entries text[];
  global_table_defaults text[];
  auth_table_defaults text[];
  global_function_defaults text[];
  auth_function_defaults text[];
  expected_table_acl text[] := ARRAY[
    'sultanix_migrator|sultanix_auth_app|DELETE|false',
    'sultanix_migrator|sultanix_auth_app|INSERT|false',
    'sultanix_migrator|sultanix_auth_app|SELECT|false',
    'sultanix_migrator|sultanix_auth_app|UPDATE|false'
  ];
  expected_auth_table_defaults text[] := ARRAY[
    'sultanix_migrator|sultanix_auth_app|DELETE|false',
    'sultanix_migrator|sultanix_auth_app|INSERT|false',
    'sultanix_migrator|sultanix_auth_app|SELECT|false',
    'sultanix_migrator|sultanix_auth_app|UPDATE|false'
  ];
  expected_indexes text[] := ARRAY[
    'account_pkey|account', 'auth_account_user_id_idx|account',
    'auth_rate_limit_key_uidx|rateLimit', 'auth_session_token_uidx|session',
    'auth_session_user_id_idx|session', 'auth_user_email_uidx|user',
    'auth_verification_identifier_idx|verification', 'rateLimit_pkey|rateLimit',
    'session_pkey|session', 'user_pkey|user', 'verification_pkey|verification'
  ];
  expected_unique_indexes text[] := ARRAY[
    'account_pkey|account', 'auth_rate_limit_key_uidx|rateLimit',
    'auth_session_token_uidx|session', 'auth_user_email_uidx|user',
    'rateLimit_pkey|rateLimit', 'session_pkey|session',
    'user_pkey|user', 'verification_pkey|verification'
  ];
  expected_tables text[] := ARRAY['account', 'rateLimit', 'session', 'user', 'verification'];
  expected_policies text[] := ARRAY[
    'account|auth_account_service_access|PERMISSIVE|{sultanix_auth_app}|ALL|true|true',
    'rateLimit|auth_rate_limit_service_access|PERMISSIVE|{sultanix_auth_app}|ALL|true|true',
    'session|auth_session_service_access|PERMISSIVE|{sultanix_auth_app}|ALL|true|true',
    'user|auth_user_service_access|PERMISSIVE|{sultanix_auth_app}|ALL|true|true',
    'verification|auth_verification_service_access|PERMISSIVE|{sultanix_auth_app}|ALL|true|true'
  ];
  actual_policies text[];
BEGIN
  IF current_user <> 'sultanix_migrator' THEN
    RAISE EXCEPTION 'Auth postconditions must run as sultanix_migrator';
  END IF;
  SELECT oid INTO migrator_oid FROM pg_catalog.pg_roles WHERE rolname = 'sultanix_migrator';
  SELECT oid INTO auth_app_oid FROM pg_catalog.pg_roles WHERE rolname = 'sultanix_auth_app';
  SELECT oid INTO auth_schema_oid FROM pg_catalog.pg_namespace WHERE nspname = 'auth';

  SELECT n.nspowner::regrole::text INTO auth_owner
  FROM pg_catalog.pg_namespace n WHERE n.nspname = 'auth';
  SELECT COALESCE(array_agg(c.relname::text ORDER BY c.relname::text COLLATE "C"), ARRAY[]::text[])
  INTO table_names
  FROM pg_catalog.pg_class c
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'auth' AND c.relkind = 'r';
  SELECT COALESCE(array_agg(index_class.relname::text || '|' || table_class.relname::text
      ORDER BY (index_class.relname::text || '|' || table_class.relname::text) COLLATE "C"), ARRAY[]::text[])
  INTO index_map
  FROM pg_catalog.pg_class index_class
  JOIN pg_catalog.pg_namespace n ON n.oid = index_class.relnamespace
  JOIN pg_catalog.pg_index ix ON ix.indexrelid = index_class.oid
  JOIN pg_catalog.pg_class table_class ON table_class.oid = ix.indrelid
  WHERE n.nspname = 'auth' AND index_class.relkind = 'i';
  SELECT COALESCE(array_agg(index_class.relname::text || '|' || table_class.relname::text
      ORDER BY (index_class.relname::text || '|' || table_class.relname::text) COLLATE "C"), ARRAY[]::text[])
  INTO unique_index_map
  FROM pg_catalog.pg_class index_class
  JOIN pg_catalog.pg_namespace n ON n.oid = index_class.relnamespace
  JOIN pg_catalog.pg_index ix ON ix.indexrelid = index_class.oid
  JOIN pg_catalog.pg_class table_class ON table_class.oid = ix.indrelid
  WHERE n.nspname = 'auth' AND index_class.relkind = 'i' AND ix.indisunique;
  IF unique_index_map IS DISTINCT FROM expected_unique_indexes THEN
    RAISE EXCEPTION 'Auth unique-index inventory or table mappings do not match the approved contract';
  END IF;

  IF EXISTS (
    SELECT 1 FROM pg_catalog.pg_class index_class
    JOIN pg_catalog.pg_namespace n ON n.oid = index_class.relnamespace
    JOIN pg_catalog.pg_index ix ON ix.indexrelid = index_class.oid
    WHERE n.nspname = 'auth' AND index_class.relkind = 'i'
      AND (index_class.relowner <> migrator_oid OR NOT ix.indisvalid OR NOT ix.indisready)
  ) THEN
    RAISE EXCEPTION 'Auth indexes must be valid, ready, and owned by sultanix_migrator';
  END IF;

  IF auth_owner IS DISTINCT FROM 'sultanix_migrator'
    OR table_names IS DISTINCT FROM expected_tables
    OR index_map IS DISTINCT FROM expected_indexes
    OR EXISTS (
      SELECT 1 FROM pg_catalog.pg_class c
      JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
      WHERE n.nspname = 'auth' AND c.relkind NOT IN ('r', 'i')
    )
    OR EXISTS (
      SELECT 1 FROM pg_catalog.pg_class c
      JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
      WHERE n.nspname = 'auth' AND c.relkind = 'r'
        AND (c.relowner <> migrator_oid OR NOT c.relrowsecurity OR NOT c.relforcerowsecurity)
    ) THEN
    RAISE EXCEPTION 'Auth ownership, exact relation/index inventory, or forced-RLS postcondition failed';
  END IF;

  SELECT COALESCE(array_agg(format('%s|%s|%s|%s', pg_catalog.pg_get_userbyid(acl.grantor),
      CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(acl.grantee) END,
      acl.privilege_type, acl.is_grantable::text)
      ORDER BY pg_catalog.pg_get_userbyid(acl.grantor),
        CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(acl.grantee) END,
        acl.privilege_type, acl.is_grantable), ARRAY[]::text[])
  INTO schema_acl_entries
  FROM pg_catalog.pg_namespace n
  CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(n.nspacl, pg_catalog.acldefault('n', n.nspowner))) acl
  WHERE n.oid = auth_schema_oid AND acl.grantee <> n.nspowner;
  IF schema_acl_entries IS DISTINCT FROM ARRAY['sultanix_migrator|sultanix_auth_app|USAGE|false']::text[] THEN
    RAISE EXCEPTION 'Auth schema ACLs do not exactly grant non-grantable USAGE only to sultanix_auth_app';
  END IF;

  IF EXISTS (
    SELECT 1
    FROM pg_catalog.pg_class c
    CROSS JOIN LATERAL (
      SELECT COALESCE(array_agg(format('%s|%s|%s|%s', pg_catalog.pg_get_userbyid(acl.grantor),
          pg_catalog.pg_get_userbyid(acl.grantee), acl.privilege_type, acl.is_grantable::text)
          ORDER BY format('%s|%s|%s|%s', pg_catalog.pg_get_userbyid(acl.grantor),
            pg_catalog.pg_get_userbyid(acl.grantee), acl.privilege_type, acl.is_grantable::text)), ARRAY[]::text[]) AS entries
      FROM pg_catalog.aclexplode(COALESCE(c.relacl, pg_catalog.acldefault('r', c.relowner))) acl
      WHERE acl.grantee <> c.relowner
    ) table_acl
    WHERE c.relnamespace = auth_schema_oid AND c.relname = ANY(expected_tables) AND c.relkind = 'r'
      AND table_acl.entries IS DISTINCT FROM expected_table_acl
  ) THEN
    RAISE EXCEPTION 'Auth table ACLs do not exactly grant non-grantable DML only to sultanix_auth_app';
  END IF;

  SELECT COALESCE(array_agg(format('%s|%s|%s|%s', pg_catalog.pg_get_userbyid(acl.grantor),
      pg_catalog.pg_get_userbyid(acl.grantee), acl.privilege_type, acl.is_grantable::text)
      ORDER BY format('%s|%s|%s|%s', pg_catalog.pg_get_userbyid(acl.grantor),
        pg_catalog.pg_get_userbyid(acl.grantee), acl.privilege_type, acl.is_grantable::text)), ARRAY[]::text[])
  INTO global_table_defaults
  FROM pg_catalog.pg_roles owner_role
  LEFT JOIN pg_catalog.pg_default_acl d
    ON d.defaclrole = owner_role.oid AND d.defaclobjtype = 'r' AND d.defaclnamespace = 0
  CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(d.defaclacl, pg_catalog.acldefault('r', owner_role.oid))) acl
  WHERE owner_role.oid = migrator_oid AND acl.grantee <> owner_role.oid;
  IF global_table_defaults <> ARRAY[]::text[] THEN
    RAISE EXCEPTION 'Global migrator table defaults grant unexpected privileges';
  END IF;

  SELECT COALESCE(array_agg(format('%s|%s|%s|%s', pg_catalog.pg_get_userbyid(acl.grantor),
      pg_catalog.pg_get_userbyid(acl.grantee), acl.privilege_type, acl.is_grantable::text)
      ORDER BY format('%s|%s|%s|%s', pg_catalog.pg_get_userbyid(acl.grantor),
        pg_catalog.pg_get_userbyid(acl.grantee), acl.privilege_type, acl.is_grantable::text)), ARRAY[]::text[])
  INTO auth_table_defaults
  FROM pg_catalog.pg_default_acl d
  CROSS JOIN LATERAL pg_catalog.aclexplode(d.defaclacl) acl
  WHERE d.defaclrole = migrator_oid AND d.defaclnamespace = auth_schema_oid
    AND d.defaclobjtype = 'r' AND acl.grantee <> migrator_oid;
  IF auth_table_defaults IS DISTINCT FROM expected_auth_table_defaults THEN
    RAISE EXCEPTION 'Auth future-table defaults do not exactly grant non-grantable DML only to sultanix_auth_app';
  END IF;

  SELECT COALESCE(array_agg(format('%s|%s|%s', pg_catalog.pg_get_userbyid(acl.grantor),
      CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(acl.grantee) END,
      acl.privilege_type) ORDER BY format('%s|%s|%s', pg_catalog.pg_get_userbyid(acl.grantor),
        CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(acl.grantee) END,
        acl.privilege_type)), ARRAY[]::text[])
  INTO global_function_defaults
  FROM pg_catalog.pg_roles owner_role
  LEFT JOIN pg_catalog.pg_default_acl d
    ON d.defaclrole = owner_role.oid AND d.defaclobjtype = 'f' AND d.defaclnamespace = 0
  CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(d.defaclacl, pg_catalog.acldefault('f', owner_role.oid))) acl
  WHERE owner_role.oid = migrator_oid AND acl.grantee <> owner_role.oid;
  IF global_function_defaults <> ARRAY[]::text[] THEN
    RAISE EXCEPTION 'Global migrator function defaults grant unexpected EXECUTE privileges';
  END IF;

  SELECT COALESCE(array_agg(format('%s|%s|%s', pg_catalog.pg_get_userbyid(acl.grantor),
      CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(acl.grantee) END,
      acl.privilege_type) ORDER BY format('%s|%s|%s', pg_catalog.pg_get_userbyid(acl.grantor),
        CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(acl.grantee) END,
        acl.privilege_type)), ARRAY[]::text[])
  INTO auth_function_defaults
  FROM pg_catalog.pg_default_acl d
  CROSS JOIN LATERAL pg_catalog.aclexplode(d.defaclacl) acl
  WHERE d.defaclrole = migrator_oid AND d.defaclnamespace = auth_schema_oid
    AND d.defaclobjtype = 'f' AND acl.grantee <> migrator_oid;
  IF auth_function_defaults <> ARRAY[]::text[] THEN
    RAISE EXCEPTION 'Auth future-function defaults grant unexpected EXECUTE privileges';
  END IF;

  SELECT COALESCE(array_agg(format('%s|%s|%s|%s|%s|%s|%s', tablename, policyname,
      permissive, roles::text, cmd,
      lower(replace(replace(COALESCE(qual, ''), '(', ''), ')', '')),
      lower(replace(replace(COALESCE(with_check, ''), '(', ''), ')', '')))
      ORDER BY tablename COLLATE "C", policyname COLLATE "C"), ARRAY[]::text[])
  INTO actual_policies
  FROM pg_catalog.pg_policies WHERE schemaname = 'auth';
  IF actual_policies IS DISTINCT FROM expected_policies THEN
    RAISE EXCEPTION 'Auth policies do not exactly match their table, name, command, role, and expression contract';
  END IF;
END;
$auth_postcondition$;
