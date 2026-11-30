-- Security hardening: signed, expiring DB capabilities and command-specific RLS.
-- Provision sultanix_app, sultanix_context_owner, and sultanix_migrator before applying.
-- sultanix_migrator must be NOINHERIT and a SET-eligible member of sultanix_context_owner.
-- pgcrypto must be installed by the database administrator (or migration principal).
DO $migration_guard$
BEGIN
  IF current_user <> 'sultanix_migrator' THEN
    RAISE EXCEPTION 'Apply migrations only after SET ROLE sultanix_migrator';
  END IF;
END;
$migration_guard$;
--> statement-breakpoint
CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public;
--> statement-breakpoint
DO $roles$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'sultanix_app')
     OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'sultanix_context_owner')
     OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'sultanix_migrator') THEN
    RAISE EXCEPTION 'Provision sultanix_app, sultanix_context_owner, and sultanix_migrator before migrations';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'sultanix_app'
    AND (rolsuper OR rolbypassrls OR rolcanlogin OR rolcreaterole OR rolcreatedb OR rolreplication)) THEN
    RAISE EXCEPTION 'sultanix_app must be a restricted NOLOGIN/NOSUPERUSER/NOBYPASSRLS group without role-management or replication attributes';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'sultanix_context_owner'
    AND (rolsuper OR rolbypassrls OR rolcanlogin OR rolinherit OR rolcreaterole OR rolcreatedb OR rolreplication)) THEN
    RAISE EXCEPTION 'sultanix_context_owner must be a restricted NOLOGIN/NOINHERIT/NOSUPERUSER/NOBYPASSRLS owner without role-management or replication attributes';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'sultanix_migrator' AND (rolsuper OR rolbypassrls OR rolcanlogin OR rolinherit OR rolcreaterole OR rolcreatedb OR rolreplication)) THEN
    RAISE EXCEPTION 'sultanix_migrator must be NOLOGIN, NOSUPERUSER, NOBYPASSRLS, and lack role-management/replication attributes';
  END IF;
  IF NOT pg_catalog.pg_has_role('sultanix_migrator', 'sultanix_context_owner', 'MEMBER') THEN
    RAISE EXCEPTION 'sultanix_migrator must be able to SET ROLE sultanix_context_owner for SECURITY DEFINER ownership transfers';
  END IF;
  IF pg_catalog.pg_has_role('sultanix_app', 'sultanix_context_owner', 'MEMBER')
     OR pg_catalog.pg_has_role('sultanix_app', 'sultanix_migrator', 'MEMBER') THEN
    RAISE EXCEPTION 'sultanix_app must not be a member of context-owner or migration roles';
  END IF;
END;
$roles$;
--> statement-breakpoint
CREATE TABLE sultanix.context_signing_keys (
  key_id text PRIMARY KEY,
  secret bytea NOT NULL CHECK (octet_length(secret) >= 32),
  valid_from timestamptz NOT NULL DEFAULT now(),
  valid_until timestamptz,
  CHECK (valid_until IS NULL OR valid_until > valid_from)
);
--> statement-breakpoint
ALTER TABLE sultanix.context_signing_keys ENABLE ROW LEVEL SECURITY;
--> statement-breakpoint
ALTER TABLE sultanix.context_signing_keys FORCE ROW LEVEL SECURITY;
--> statement-breakpoint
CREATE POLICY context_keys_context_owner_read ON sultanix.context_signing_keys
  FOR SELECT TO sultanix_context_owner USING (true);
--> statement-breakpoint
CREATE OR REPLACE FUNCTION sultanix.verify_context_proof(
  proof_key_id text, proof_payload text, proof_signature text
) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, sultanix
AS $verify$
DECLARE
  claims jsonb;
  key_secret bytea;
  issued_at_ms numeric;
  expires_at_ms numeric;
  expected bytea;
BEGIN
  IF proof_key_id IS NULL OR proof_payload IS NULL OR proof_signature IS NULL THEN
    RETURN false;
  END IF;
  claims := proof_payload::jsonb;
  IF jsonb_typeof(claims) <> 'array' OR jsonb_array_length(claims) <> 9
     OR claims ->> 0 <> '1'
     OR COALESCE(claims ->> 1, '') = ''
     OR COALESCE(claims ->> 2, '') = ''
     OR COALESCE(claims ->> 3, '') = ''
     OR COALESCE(claims ->> 4, '') = ''
     OR COALESCE(claims ->> 5, '') = ''
     OR COALESCE(claims ->> 8, '') = '' THEN
    RETURN false;
  END IF;
  issued_at_ms := (claims ->> 6)::numeric;
  expires_at_ms := (claims ->> 7)::numeric;
  IF issued_at_ms > (extract(epoch FROM clock_timestamp()) * 1000)::numeric + 5000
     OR expires_at_ms <= (extract(epoch FROM clock_timestamp()) * 1000)::numeric
     OR expires_at_ms <= issued_at_ms
     OR expires_at_ms - issued_at_ms > 30000 THEN
    RETURN false;
  END IF;

  SELECT signing_key.secret INTO key_secret
    FROM sultanix.context_signing_keys AS signing_key
   WHERE signing_key.key_id = proof_key_id
     AND signing_key.valid_from <= clock_timestamp()
     AND (signing_key.valid_until IS NULL OR signing_key.valid_until > clock_timestamp());
  IF key_secret IS NULL THEN RETURN false; END IF;

  expected := public.hmac(convert_to(proof_payload, 'UTF8'), key_secret, 'sha256');
  RETURN decode(proof_signature, 'hex') = expected;
EXCEPTION WHEN OTHERS THEN
  -- Malformed/untrusted connection settings fail closed instead of raising through RLS.
  RETURN false;
END;
$verify$;
--> statement-breakpoint
CREATE OR REPLACE FUNCTION sultanix.context_claim(claim_index integer) RETURNS text
LANGUAGE plpgsql STABLE
SET search_path = pg_catalog, sultanix
AS $claim$
DECLARE proof text;
BEGIN
  proof := current_setting('sultanix.context_payload', true);
  IF proof IS NULL OR proof = '' THEN RETURN NULL; END IF;
  RETURN proof::jsonb ->> claim_index;
EXCEPTION WHEN OTHERS THEN RETURN NULL;
END;
$claim$;
--> statement-breakpoint
CREATE OR REPLACE FUNCTION sultanix.context_valid() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, sultanix
AS $$
  SELECT sultanix.verify_context_proof(
    current_setting('sultanix.context_key_id', true),
    current_setting('sultanix.context_payload', true),
    current_setting('sultanix.context_signature', true)
  )
$$;
--> statement-breakpoint
CREATE OR REPLACE FUNCTION sultanix.current_business_id() RETURNS uuid
LANGUAGE sql STABLE
SET search_path = pg_catalog, sultanix
AS $$ SELECT NULLIF(sultanix.context_claim(3), '')::uuid $$;
--> statement-breakpoint
CREATE OR REPLACE FUNCTION sultanix.current_branch_id() RETURNS uuid
LANGUAGE sql STABLE
SET search_path = pg_catalog, sultanix
AS $$ SELECT NULLIF(sultanix.context_claim(4), '')::uuid $$;
--> statement-breakpoint
CREATE OR REPLACE FUNCTION sultanix.current_user_id() RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, sultanix
AS $$
  SELECT identity.user_id
    FROM public.user_identities AS identity
    JOIN public.users AS app_user ON app_user.id = identity.user_id AND app_user.disabled_at IS NULL
   WHERE sultanix.context_valid()
     AND identity.issuer = sultanix.context_claim(1)
     AND identity.subject = sultanix.context_claim(2)
   LIMIT 1
$$;
--> statement-breakpoint
CREATE OR REPLACE FUNCTION sultanix.current_permission() RETURNS text
LANGUAGE sql STABLE
SET search_path = pg_catalog, sultanix
AS $$ SELECT NULLIF(sultanix.context_claim(5), '') $$;
--> statement-breakpoint
DROP FUNCTION IF EXISTS sultanix.authorize_tenant_context(text, text, uuid, uuid, text);
--> statement-breakpoint
CREATE OR REPLACE FUNCTION sultanix.authorize_tenant_context(
  proof_key_id text, proof_payload text, proof_signature text
) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, sultanix
AS $tenant_auth$
DECLARE
  claims jsonb;
  resolved_user_id uuid;
  resolved_role_id uuid;
BEGIN
  IF NOT sultanix.verify_context_proof(proof_key_id, proof_payload, proof_signature) THEN
    RAISE EXCEPTION 'invalid tenant context proof' USING ERRCODE = '42501';
  END IF;
  claims := proof_payload::jsonb;

  SELECT identity.user_id, COALESCE(branch_grant.role_id, membership.role_id)
    INTO resolved_user_id, resolved_role_id
    FROM public.user_identities AS identity
    JOIN public.users AS app_user
      ON app_user.id = identity.user_id AND app_user.disabled_at IS NULL
    JOIN public.business_memberships AS membership
      ON membership.user_id = identity.user_id
     AND membership.business_id = (claims ->> 3)::uuid
     AND membership.status = 'active'
    JOIN public.branches AS branch
      ON branch.id = (claims ->> 4)::uuid
     AND branch.business_id = (claims ->> 3)::uuid
     AND branch.status = 'active'
    JOIN public.branch_memberships AS branch_grant
      ON branch_grant.membership_id = membership.id
     AND branch_grant.business_id = membership.business_id
     AND branch_grant.branch_id = branch.id
     AND branch_grant.status = 'active'
   WHERE identity.issuer = claims ->> 1
     AND identity.subject = claims ->> 2
   LIMIT 1;

  IF resolved_user_id IS NULL OR resolved_role_id IS NULL THEN
    RAISE EXCEPTION 'tenant access denied' USING ERRCODE = '42501';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM public.role_permissions AS assignment
     WHERE assignment.business_id = (claims ->> 3)::uuid
       AND assignment.role_id = resolved_role_id
       AND assignment.permission_code = claims ->> 5
  ) THEN
    RAISE EXCEPTION 'tenant permission denied' USING ERRCODE = '42501';
  END IF;

  -- Local transaction settings are transport only; every RLS policy verifies the HMAC.
  PERFORM set_config('sultanix.context_key_id', proof_key_id, true);
  PERFORM set_config('sultanix.context_payload', proof_payload, true);
  PERFORM set_config('sultanix.context_signature', proof_signature, true);
  RETURN resolved_user_id;
END;
$tenant_auth$;
--> statement-breakpoint
CREATE OR REPLACE FUNCTION sultanix.trusted_maintenance_session() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog
AS $$
  SELECT CASE
    WHEN COALESCE(current_setting('role', true), 'none') NOT IN ('', 'none') THEN
      current_setting('role', true) = 'sultanix_migrator'
    ELSE
      COALESCE((
        SELECT role_record.rolsuper
          FROM pg_catalog.pg_roles AS role_record
         WHERE role_record.rolname = session_user
      ), false)
      OR pg_catalog.pg_has_role(session_user, 'sultanix_migrator', 'MEMBER')
  END
$$;
--> statement-breakpoint
CREATE OR REPLACE FUNCTION sultanix.context_actor_role_id() RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, sultanix
AS $$
  SELECT COALESCE(branch_grant.role_id, membership.role_id)
    FROM public.user_identities AS identity
    JOIN public.users AS app_user
      ON app_user.id = identity.user_id AND app_user.disabled_at IS NULL
    JOIN public.business_memberships AS membership
      ON membership.user_id = identity.user_id
     AND membership.business_id = sultanix.current_business_id()
     AND membership.status = 'active'
    JOIN public.branches AS branch
      ON branch.id = sultanix.current_branch_id()
     AND branch.business_id = membership.business_id
     AND branch.status = 'active'
    JOIN public.branch_memberships AS branch_grant
      ON branch_grant.membership_id = membership.id
     AND branch_grant.business_id = membership.business_id
     AND branch_grant.branch_id = branch.id
     AND branch_grant.status = 'active'
   WHERE sultanix.context_valid()
     AND identity.issuer = sultanix.context_claim(1)
     AND identity.subject = sultanix.context_claim(2)
   LIMIT 1
$$;
--> statement-breakpoint
CREATE OR REPLACE FUNCTION sultanix.context_actor_has_permission(requested_permission text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, sultanix
AS $$
  SELECT sultanix.context_valid()
     AND EXISTS (
       SELECT 1 FROM public.role_permissions AS grant_row
        WHERE grant_row.business_id = sultanix.current_business_id()
          AND grant_row.role_id = sultanix.context_actor_role_id()
          AND grant_row.permission_code = requested_permission
     )
$$;
--> statement-breakpoint
CREATE OR REPLACE FUNCTION sultanix.context_actor_is_owner() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, sultanix
AS $$
  SELECT EXISTS (
    SELECT 1 FROM public.roles AS actor_role
     WHERE actor_role.business_id = sultanix.current_business_id()
       AND actor_role.id = sultanix.context_actor_role_id()
       AND actor_role.is_built_in = true
       AND actor_role.system_key = 'owner'
  )
$$;
--> statement-breakpoint
CREATE OR REPLACE FUNCTION sultanix.context_can_delegate_permission(requested_permission text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, sultanix
AS $$
  SELECT sultanix.context_actor_is_owner()
      OR (sultanix.context_actor_has_permission('roles.manage')
          AND sultanix.context_actor_has_permission(requested_permission))
$$;
--> statement-breakpoint
CREATE OR REPLACE FUNCTION sultanix.context_can_assign_role(target_role_id uuid) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, sultanix
AS $assign_role$
DECLARE actor_role_id uuid;
BEGIN
  IF NOT sultanix.context_valid() OR target_role_id IS NULL THEN RETURN false; END IF;
  IF sultanix.context_actor_is_owner() THEN RETURN true; END IF;
  IF NOT sultanix.context_actor_has_permission('membership.manage') THEN RETURN false; END IF;
  IF EXISTS (
    SELECT 1 FROM public.roles AS target_role
     WHERE target_role.business_id = sultanix.current_business_id()
       AND target_role.id = target_role_id
       AND target_role.system_key = 'owner'
  ) THEN RETURN false; END IF;

  actor_role_id := sultanix.context_actor_role_id();
  IF actor_role_id IS NULL THEN RETURN false; END IF;
  RETURN NOT EXISTS (
    SELECT 1 FROM public.role_permissions AS target_grant
     WHERE target_grant.business_id = sultanix.current_business_id()
       AND target_grant.role_id = target_role_id
       AND NOT EXISTS (
         SELECT 1 FROM public.role_permissions AS actor_grant
          WHERE actor_grant.business_id = sultanix.current_business_id()
            AND actor_grant.role_id = actor_role_id
            AND actor_grant.permission_code = target_grant.permission_code
       )
  );
END;
$assign_role$;
--> statement-breakpoint

CREATE OR REPLACE FUNCTION sultanix.guard_role_catalog_write() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, sultanix
AS $guard_role$
DECLARE actor_is_owner boolean;
BEGIN
  IF sultanix.trusted_maintenance_session() THEN
    IF TG_OP = 'DELETE' THEN RETURN OLD; ELSE RETURN NEW; END IF;
  END IF;
  IF NOT sultanix.context_actor_has_permission('roles.manage') THEN
    RAISE EXCEPTION 'role management permission denied' USING ERRCODE = '42501';
  END IF;
  actor_is_owner := sultanix.context_actor_is_owner();

  IF TG_OP = 'DELETE' THEN
    IF NOT actor_is_owner AND (OLD.is_built_in OR OLD.system_key IS NOT NULL) THEN
      RAISE EXCEPTION 'built-in roles are owner-managed' USING ERRCODE = '42501';
    END IF;
    RETURN OLD;
  END IF;

  IF TG_OP = 'UPDATE' THEN
    IF NEW.id IS DISTINCT FROM OLD.id OR NEW.business_id IS DISTINCT FROM OLD.business_id THEN
      RAISE EXCEPTION 'role identity and business are immutable' USING ERRCODE = '42501';
    END IF;
    IF NOT actor_is_owner AND (
      OLD.is_built_in OR NEW.is_built_in OR OLD.system_key IS NOT NULL OR NEW.system_key IS NOT NULL
    ) THEN
      RAISE EXCEPTION 'built-in roles and system keys are owner-managed' USING ERRCODE = '42501';
    END IF;
  ELSIF NOT actor_is_owner AND (NEW.is_built_in OR NEW.system_key IS NOT NULL) THEN
    RAISE EXCEPTION 'only an owner may create built-in roles or system keys' USING ERRCODE = '42501';
  END IF;

  IF NEW.system_key = 'owner' AND NEW.is_built_in = false THEN
    RAISE EXCEPTION 'the protected Owner role must be built in' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$guard_role$;
--> statement-breakpoint
CREATE OR REPLACE FUNCTION sultanix.guard_role_permission_write() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, sultanix
AS $guard_role_permission$
DECLARE
  actor_is_owner boolean;
  target_is_protected boolean;
BEGIN
  IF sultanix.trusted_maintenance_session() THEN
    IF TG_OP = 'DELETE' THEN RETURN OLD; ELSE RETURN NEW; END IF;
  END IF;
  IF NOT sultanix.context_actor_has_permission('roles.manage') THEN
    RAISE EXCEPTION 'role permission management denied' USING ERRCODE = '42501';
  END IF;
  actor_is_owner := sultanix.context_actor_is_owner();

  IF TG_OP <> 'INSERT' THEN
    SELECT role_record.is_built_in OR role_record.system_key = 'owner'
      INTO target_is_protected
      FROM public.roles AS role_record
     WHERE role_record.business_id = OLD.business_id AND role_record.id = OLD.role_id;
    IF COALESCE(target_is_protected, false) AND NOT actor_is_owner THEN
      RAISE EXCEPTION 'built-in role permissions are owner-managed' USING ERRCODE = '42501';
    END IF;
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
  END IF;

  SELECT role_record.is_built_in OR role_record.system_key = 'owner'
    INTO target_is_protected
    FROM public.roles AS role_record
   WHERE role_record.business_id = NEW.business_id AND role_record.id = NEW.role_id;
  IF COALESCE(target_is_protected, false) AND NOT actor_is_owner THEN
    RAISE EXCEPTION 'built-in role permissions are owner-managed' USING ERRCODE = '42501';
  END IF;
  IF NOT actor_is_owner AND NOT sultanix.context_can_delegate_permission(NEW.permission_code) THEN
    RAISE EXCEPTION 'permission exceeds the actor delegation ceiling' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$guard_role_permission$;
--> statement-breakpoint
CREATE OR REPLACE FUNCTION sultanix.guard_business_membership_write() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, sultanix
AS $guard_business_membership$
DECLARE actor_user_id uuid;
DECLARE actor_is_owner boolean;
DECLARE old_is_protected boolean;
BEGIN
  IF sultanix.trusted_maintenance_session() THEN
    IF TG_OP = 'DELETE' THEN RETURN OLD; ELSE RETURN NEW; END IF;
  END IF;
  IF NOT sultanix.context_actor_has_permission('membership.manage') THEN
    RAISE EXCEPTION 'membership management permission denied' USING ERRCODE = '42501';
  END IF;
  actor_user_id := sultanix.current_user_id();
  actor_is_owner := sultanix.context_actor_is_owner();

  IF TG_OP <> 'INSERT' THEN
    IF OLD.business_id IS DISTINCT FROM sultanix.current_business_id() THEN
      RAISE EXCEPTION 'membership outside authorized business' USING ERRCODE = '42501';
    END IF;
    SELECT role_record.system_key = 'owner'
      INTO old_is_protected
      FROM public.roles AS role_record
     WHERE role_record.business_id = OLD.business_id AND role_record.id = OLD.role_id;
    IF COALESCE(old_is_protected, false) AND NOT actor_is_owner THEN
      RAISE EXCEPTION 'protected Owner membership is owner-managed' USING ERRCODE = '42501';
    END IF;
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    IF NEW.id IS DISTINCT FROM OLD.id OR NEW.business_id IS DISTINCT FROM OLD.business_id
       OR NEW.user_id IS DISTINCT FROM OLD.user_id THEN
      RAISE EXCEPTION 'membership identity and business are immutable' USING ERRCODE = '42501';
    END IF;
    IF NEW.role_id IS DISTINCT FROM OLD.role_id AND OLD.user_id = actor_user_id AND NOT actor_is_owner THEN
      RAISE EXCEPTION 'members cannot promote their own business membership' USING ERRCODE = '42501';
    END IF;
    IF NEW.role_id IS DISTINCT FROM OLD.role_id AND NOT sultanix.context_can_assign_role(NEW.role_id) THEN
      RAISE EXCEPTION 'role assignment exceeds the actor delegation ceiling' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;

  IF NEW.business_id IS DISTINCT FROM sultanix.current_business_id() THEN
    RAISE EXCEPTION 'membership outside authorized business' USING ERRCODE = '42501';
  END IF;
  IF NEW.user_id = actor_user_id AND NOT actor_is_owner THEN
    RAISE EXCEPTION 'members cannot create or promote their own business membership' USING ERRCODE = '42501';
  END IF;
  IF NOT sultanix.context_can_assign_role(NEW.role_id) THEN
    RAISE EXCEPTION 'role assignment exceeds the actor delegation ceiling' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$guard_business_membership$;
--> statement-breakpoint
CREATE OR REPLACE FUNCTION sultanix.guard_branch_membership_write() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, sultanix
AS $guard_branch_membership$
DECLARE actor_user_id uuid;
DECLARE target_user_id uuid;
DECLARE business_role_id uuid;
DECLARE effective_role_id uuid;
DECLARE old_effective_role_id uuid;
DECLARE old_is_protected boolean;
DECLARE actor_is_owner boolean;
BEGIN
  IF sultanix.trusted_maintenance_session() THEN
    IF TG_OP = 'DELETE' THEN RETURN OLD; ELSE RETURN NEW; END IF;
  END IF;
  IF NOT sultanix.context_actor_has_permission('membership.manage') THEN
    RAISE EXCEPTION 'membership management permission denied' USING ERRCODE = '42501';
  END IF;
  actor_user_id := sultanix.current_user_id();
  actor_is_owner := sultanix.context_actor_is_owner();

  IF TG_OP <> 'INSERT' THEN
    IF OLD.business_id IS DISTINCT FROM sultanix.current_business_id() THEN
      RAISE EXCEPTION 'branch membership outside authorized business' USING ERRCODE = '42501';
    END IF;
    SELECT membership.user_id, membership.role_id
      INTO target_user_id, business_role_id
      FROM public.business_memberships AS membership
     WHERE membership.business_id = OLD.business_id AND membership.id = OLD.membership_id;
    old_effective_role_id := COALESCE(OLD.role_id, business_role_id);
    SELECT role_record.system_key = 'owner'
      INTO old_is_protected
      FROM public.roles AS role_record
     WHERE role_record.business_id = OLD.business_id AND role_record.id = old_effective_role_id;
    IF COALESCE(old_is_protected, false) AND NOT actor_is_owner THEN
      RAISE EXCEPTION 'protected Owner branch membership is owner-managed' USING ERRCODE = '42501';
    END IF;
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    IF NEW.business_id IS DISTINCT FROM OLD.business_id OR NEW.branch_id IS DISTINCT FROM OLD.branch_id
       OR NEW.membership_id IS DISTINCT FROM OLD.membership_id THEN
      RAISE EXCEPTION 'branch membership identity is immutable' USING ERRCODE = '42501';
    END IF;
    IF NEW.role_id IS DISTINCT FROM OLD.role_id AND target_user_id = actor_user_id AND NOT actor_is_owner THEN
      RAISE EXCEPTION 'members cannot promote their own branch membership' USING ERRCODE = '42501';
    END IF;
  ELSE
    SELECT membership.user_id, membership.role_id
      INTO target_user_id, business_role_id
      FROM public.business_memberships AS membership
     WHERE membership.business_id = NEW.business_id AND membership.id = NEW.membership_id;
  END IF;

  IF TG_OP = 'INSERT' THEN
    IF target_user_id = actor_user_id AND NOT actor_is_owner THEN
      RAISE EXCEPTION 'members cannot create their own branch membership' USING ERRCODE = '42501';
    END IF;
    effective_role_id := COALESCE(NEW.role_id, business_role_id);
    IF NOT sultanix.context_can_assign_role(effective_role_id) THEN
      RAISE EXCEPTION 'branch role assignment exceeds the actor delegation ceiling' USING ERRCODE = '42501';
    END IF;
  ELSIF NEW.role_id IS DISTINCT FROM OLD.role_id THEN
    effective_role_id := COALESCE(NEW.role_id, business_role_id);
    IF NOT sultanix.context_can_assign_role(effective_role_id) THEN
      RAISE EXCEPTION 'branch role assignment exceeds the actor delegation ceiling' USING ERRCODE = '42501';
    END IF;
  END IF;
  RETURN NEW;
END;
$guard_branch_membership$;
--> statement-breakpoint
CREATE TRIGGER roles_guard_catalog
  BEFORE INSERT OR UPDATE OR DELETE ON public.roles
  FOR EACH ROW EXECUTE FUNCTION sultanix.guard_role_catalog_write();
--> statement-breakpoint
CREATE TRIGGER role_permissions_guard_delegation
  BEFORE INSERT OR UPDATE OR DELETE ON public.role_permissions
  FOR EACH ROW EXECUTE FUNCTION sultanix.guard_role_permission_write();
--> statement-breakpoint
CREATE TRIGGER business_memberships_guard_role_assignment
  BEFORE INSERT OR UPDATE OR DELETE ON public.business_memberships
  FOR EACH ROW EXECUTE FUNCTION sultanix.guard_business_membership_write();
--> statement-breakpoint
CREATE TRIGGER branch_memberships_guard_role_assignment
  BEFORE INSERT OR UPDATE OR DELETE ON public.branch_memberships
  FOR EACH ROW EXECUTE FUNCTION sultanix.guard_branch_membership_write();
--> statement-breakpoint

REVOKE ALL ON FUNCTION sultanix.verify_context_proof(text, text, text) FROM PUBLIC;
--> statement-breakpoint
REVOKE ALL ON FUNCTION sultanix.context_claim(integer), sultanix.context_valid(),
  sultanix.current_business_id(), sultanix.current_branch_id(),
  sultanix.current_user_id(), sultanix.current_permission() FROM PUBLIC;
--> statement-breakpoint
REVOKE ALL ON FUNCTION sultanix.authorize_tenant_context(text, text, text) FROM PUBLIC;
--> statement-breakpoint
-- Temporary schema DDL privilege is required to transfer the SECURITY DEFINER
-- function ownership below; remove it immediately after those transfers.
GRANT USAGE, CREATE ON SCHEMA sultanix TO sultanix_context_owner;
--> statement-breakpoint
REVOKE ALL ON FUNCTION
  sultanix.trusted_maintenance_session(), sultanix.context_actor_role_id(),
  sultanix.context_actor_has_permission(text), sultanix.context_actor_is_owner(),
  sultanix.context_can_delegate_permission(text), sultanix.context_can_assign_role(uuid),
  sultanix.guard_role_catalog_write(), sultanix.guard_role_permission_write(),
  sultanix.guard_business_membership_write(), sultanix.guard_branch_membership_write()
  FROM PUBLIC;
--> statement-breakpoint
ALTER FUNCTION sultanix.verify_context_proof(text, text, text) OWNER TO sultanix_context_owner;
--> statement-breakpoint
ALTER FUNCTION sultanix.context_valid() OWNER TO sultanix_context_owner;
--> statement-breakpoint
ALTER FUNCTION sultanix.current_user_id() OWNER TO sultanix_context_owner;
--> statement-breakpoint
ALTER FUNCTION sultanix.authorize_tenant_context(text, text, text) OWNER TO sultanix_context_owner;
--> statement-breakpoint
ALTER FUNCTION sultanix.trusted_maintenance_session() OWNER TO sultanix_context_owner;
--> statement-breakpoint
ALTER FUNCTION sultanix.context_actor_role_id() OWNER TO sultanix_context_owner;
--> statement-breakpoint
ALTER FUNCTION sultanix.context_actor_has_permission(text) OWNER TO sultanix_context_owner;
--> statement-breakpoint
ALTER FUNCTION sultanix.context_actor_is_owner() OWNER TO sultanix_context_owner;
--> statement-breakpoint
ALTER FUNCTION sultanix.context_can_delegate_permission(text) OWNER TO sultanix_context_owner;
--> statement-breakpoint
ALTER FUNCTION sultanix.context_can_assign_role(uuid) OWNER TO sultanix_context_owner;
--> statement-breakpoint
ALTER FUNCTION sultanix.guard_role_catalog_write() OWNER TO sultanix_context_owner;
--> statement-breakpoint
ALTER FUNCTION sultanix.guard_role_permission_write() OWNER TO sultanix_context_owner;
--> statement-breakpoint
ALTER FUNCTION sultanix.guard_business_membership_write() OWNER TO sultanix_context_owner;
--> statement-breakpoint
ALTER FUNCTION sultanix.guard_branch_membership_write() OWNER TO sultanix_context_owner;
--> statement-breakpoint
REVOKE CREATE ON SCHEMA sultanix FROM sultanix_context_owner;
--> statement-breakpoint
GRANT USAGE ON SCHEMA public, sultanix TO sultanix_app, sultanix_context_owner;
--> statement-breakpoint
GRANT SELECT ON sultanix.context_signing_keys TO sultanix_context_owner;
--> statement-breakpoint
-- The context owner already owns context_valid/current_user_id, so their
-- EXECUTE privileges are implicit; grant only the functions still owned here.
GRANT EXECUTE ON FUNCTION sultanix.context_claim(integer),
  sultanix.current_business_id(), sultanix.current_branch_id(),
  sultanix.current_permission() TO sultanix_context_owner;
--> statement-breakpoint
GRANT SELECT ON public.users, public.user_identities, public.business_memberships,
  public.branches, public.branch_memberships, public.roles, public.role_permissions
  TO sultanix_context_owner;
--> statement-breakpoint
CREATE POLICY users_context_owner_read ON public.users
  FOR SELECT TO sultanix_context_owner USING (true);
--> statement-breakpoint
CREATE POLICY identities_context_owner_read ON public.user_identities
  FOR SELECT TO sultanix_context_owner USING (true);
--> statement-breakpoint
CREATE POLICY memberships_context_owner_read ON public.business_memberships
  FOR SELECT TO sultanix_context_owner USING (true);
--> statement-breakpoint
CREATE POLICY branches_context_owner_read ON public.branches
  FOR SELECT TO sultanix_context_owner USING (true);
--> statement-breakpoint
CREATE POLICY branch_memberships_context_owner_read ON public.branch_memberships
  FOR SELECT TO sultanix_context_owner USING (true);
--> statement-breakpoint
CREATE POLICY roles_context_owner_read ON public.roles
  FOR SELECT TO sultanix_context_owner USING (true);
--> statement-breakpoint
CREATE POLICY role_permissions_context_owner_read ON public.role_permissions
  FOR SELECT TO sultanix_context_owner USING (true);
--> statement-breakpoint
CREATE POLICY permissions_context_owner_read ON public.permissions
  FOR SELECT TO sultanix_context_owner USING (true);
--> statement-breakpoint

-- Force even platform/global identity tables through least-privilege access. The
-- non-login context owner receives only the lookup SELECT paths above.
ALTER TABLE public.users ENABLE ROW LEVEL SECURITY;
--> statement-breakpoint
ALTER TABLE public.users FORCE ROW LEVEL SECURITY;
--> statement-breakpoint
ALTER TABLE public.user_identities ENABLE ROW LEVEL SECURITY;
--> statement-breakpoint
ALTER TABLE public.user_identities FORCE ROW LEVEL SECURITY;
--> statement-breakpoint
ALTER TABLE public.permissions ENABLE ROW LEVEL SECURITY;
--> statement-breakpoint
ALTER TABLE public.permissions FORCE ROW LEVEL SECURITY;
--> statement-breakpoint

-- Migration owner DML remains available under FORCE RLS without granting it to app.
DO $migration_policies$
DECLARE table_item text;
BEGIN
  FOREACH table_item IN ARRAY ARRAY[
    'audit_events', 'branch_memberships', 'branches', 'business_memberships', 'businesses',
    'customers', 'employees', 'financial_records', 'inventory_items', 'permissions',
    'role_permissions', 'roles', 'user_identities', 'users'
  ] LOOP
    EXECUTE format(
      'CREATE POLICY %I ON public.%I FOR ALL TO sultanix_migrator USING (true) WITH CHECK (true)',
      table_item || '_migrator_all', table_item
    );
  END LOOP;
END;
$migration_policies$;
--> statement-breakpoint
CREATE POLICY context_keys_migrator_all ON sultanix.context_signing_keys
  FOR ALL TO sultanix_migrator USING (true) WITH CHECK (true);
--> statement-breakpoint

-- Replace every permissive FOR ALL custom-GUC policy with signed, operation-specific policies.
DROP POLICY IF EXISTS businesses_tenant_isolation ON public.businesses;
--> statement-breakpoint
DROP POLICY IF EXISTS branches_tenant_isolation ON public.branches;
--> statement-breakpoint
DROP POLICY IF EXISTS roles_tenant_isolation ON public.roles;
--> statement-breakpoint
DROP POLICY IF EXISTS business_memberships_tenant_isolation ON public.business_memberships;
--> statement-breakpoint
DROP POLICY IF EXISTS branch_memberships_tenant_isolation ON public.branch_memberships;
--> statement-breakpoint
DROP POLICY IF EXISTS role_permissions_tenant_isolation ON public.role_permissions;
--> statement-breakpoint
DROP POLICY IF EXISTS customers_tenant_branch_isolation ON public.customers;
--> statement-breakpoint
DROP POLICY IF EXISTS employees_tenant_branch_isolation ON public.employees;
--> statement-breakpoint
DROP POLICY IF EXISTS inventory_items_tenant_branch_isolation ON public.inventory_items;
--> statement-breakpoint
DROP POLICY IF EXISTS financial_records_tenant_branch_isolation ON public.financial_records;
--> statement-breakpoint
DROP POLICY IF EXISTS audit_events_tenant_select ON public.audit_events;
--> statement-breakpoint
DROP POLICY IF EXISTS audit_events_tenant_insert ON public.audit_events;
--> statement-breakpoint

CREATE POLICY businesses_read ON public.businesses FOR SELECT TO sultanix_app
  USING (sultanix.context_valid() AND id = sultanix.current_business_id() AND sultanix.current_permission() = 'business.read');
--> statement-breakpoint
CREATE POLICY businesses_insert ON public.businesses FOR INSERT TO sultanix_app
  WITH CHECK (sultanix.context_valid() AND id = sultanix.current_business_id() AND sultanix.current_permission() = 'business.manage');
--> statement-breakpoint
CREATE POLICY businesses_update ON public.businesses FOR UPDATE TO sultanix_app
  USING (sultanix.context_valid() AND id = sultanix.current_business_id() AND sultanix.current_permission() = 'business.manage')
  WITH CHECK (sultanix.context_valid() AND id = sultanix.current_business_id() AND sultanix.current_permission() = 'business.manage');
--> statement-breakpoint
CREATE POLICY businesses_delete ON public.businesses FOR DELETE TO sultanix_app
  USING (sultanix.context_valid() AND id = sultanix.current_business_id() AND sultanix.current_permission() = 'business.manage');
--> statement-breakpoint

CREATE POLICY branches_read ON public.branches FOR SELECT TO sultanix_app
  USING (sultanix.context_valid() AND business_id = sultanix.current_business_id() AND id = sultanix.current_branch_id() AND sultanix.current_permission() = 'branch.read');
--> statement-breakpoint
CREATE POLICY branches_insert ON public.branches FOR INSERT TO sultanix_app
  WITH CHECK (sultanix.context_valid() AND business_id = sultanix.current_business_id() AND sultanix.current_permission() = 'branch.manage');
--> statement-breakpoint
CREATE POLICY branches_update ON public.branches FOR UPDATE TO sultanix_app
  USING (sultanix.context_valid() AND business_id = sultanix.current_business_id() AND sultanix.current_permission() = 'branch.manage')
  WITH CHECK (sultanix.context_valid() AND business_id = sultanix.current_business_id() AND sultanix.current_permission() = 'branch.manage');
--> statement-breakpoint
CREATE POLICY branches_delete ON public.branches FOR DELETE TO sultanix_app
  USING (sultanix.context_valid() AND business_id = sultanix.current_business_id() AND sultanix.current_permission() = 'branch.manage');
--> statement-breakpoint

CREATE POLICY roles_read ON public.roles FOR SELECT TO sultanix_app
  USING (sultanix.context_valid() AND business_id = sultanix.current_business_id() AND sultanix.current_permission() = 'roles.manage');
--> statement-breakpoint
CREATE POLICY roles_insert ON public.roles FOR INSERT TO sultanix_app
  WITH CHECK (sultanix.context_valid() AND business_id = sultanix.current_business_id() AND sultanix.current_permission() = 'roles.manage');
--> statement-breakpoint
CREATE POLICY roles_update ON public.roles FOR UPDATE TO sultanix_app
  USING (sultanix.context_valid() AND business_id = sultanix.current_business_id() AND sultanix.current_permission() = 'roles.manage')
  WITH CHECK (sultanix.context_valid() AND business_id = sultanix.current_business_id() AND sultanix.current_permission() = 'roles.manage');
--> statement-breakpoint
CREATE POLICY roles_delete ON public.roles FOR DELETE TO sultanix_app
  USING (sultanix.context_valid() AND business_id = sultanix.current_business_id() AND sultanix.current_permission() = 'roles.manage');
--> statement-breakpoint

CREATE POLICY business_memberships_read ON public.business_memberships FOR SELECT TO sultanix_app
  USING (sultanix.context_valid() AND business_id = sultanix.current_business_id()
    AND sultanix.current_permission() IN ('membership.read', 'membership.manage'));
--> statement-breakpoint
CREATE POLICY business_memberships_insert ON public.business_memberships FOR INSERT TO sultanix_app
  WITH CHECK (sultanix.context_valid() AND business_id = sultanix.current_business_id() AND sultanix.current_permission() = 'membership.manage');
--> statement-breakpoint
CREATE POLICY business_memberships_update ON public.business_memberships FOR UPDATE TO sultanix_app
  USING (sultanix.context_valid() AND business_id = sultanix.current_business_id() AND sultanix.current_permission() = 'membership.manage')
  WITH CHECK (sultanix.context_valid() AND business_id = sultanix.current_business_id() AND sultanix.current_permission() = 'membership.manage');
--> statement-breakpoint
CREATE POLICY business_memberships_delete ON public.business_memberships FOR DELETE TO sultanix_app
  USING (sultanix.context_valid() AND business_id = sultanix.current_business_id() AND sultanix.current_permission() = 'membership.manage');
--> statement-breakpoint

CREATE POLICY branch_memberships_read ON public.branch_memberships FOR SELECT TO sultanix_app
  USING (sultanix.context_valid() AND business_id = sultanix.current_business_id()
    AND branch_id = sultanix.current_branch_id()
    AND sultanix.current_permission() IN ('membership.read', 'membership.manage'));
--> statement-breakpoint
CREATE POLICY branch_memberships_insert ON public.branch_memberships FOR INSERT TO sultanix_app
  WITH CHECK (sultanix.context_valid() AND business_id = sultanix.current_business_id() AND branch_id = sultanix.current_branch_id() AND sultanix.current_permission() = 'membership.manage');
--> statement-breakpoint
CREATE POLICY branch_memberships_update ON public.branch_memberships FOR UPDATE TO sultanix_app
  USING (sultanix.context_valid() AND business_id = sultanix.current_business_id() AND branch_id = sultanix.current_branch_id() AND sultanix.current_permission() = 'membership.manage')
  WITH CHECK (sultanix.context_valid() AND business_id = sultanix.current_business_id() AND branch_id = sultanix.current_branch_id() AND sultanix.current_permission() = 'membership.manage');
--> statement-breakpoint
CREATE POLICY branch_memberships_delete ON public.branch_memberships FOR DELETE TO sultanix_app
  USING (sultanix.context_valid() AND business_id = sultanix.current_business_id() AND branch_id = sultanix.current_branch_id() AND sultanix.current_permission() = 'membership.manage');
--> statement-breakpoint

CREATE POLICY role_permissions_read ON public.role_permissions FOR SELECT TO sultanix_app
  USING (sultanix.context_valid() AND business_id = sultanix.current_business_id() AND sultanix.current_permission() = 'roles.manage');
--> statement-breakpoint
CREATE POLICY role_permissions_insert ON public.role_permissions FOR INSERT TO sultanix_app
  WITH CHECK (sultanix.context_valid() AND business_id = sultanix.current_business_id() AND sultanix.current_permission() = 'roles.manage');
--> statement-breakpoint
CREATE POLICY role_permissions_update ON public.role_permissions FOR UPDATE TO sultanix_app
  USING (sultanix.context_valid() AND business_id = sultanix.current_business_id() AND sultanix.current_permission() = 'roles.manage')
  WITH CHECK (sultanix.context_valid() AND business_id = sultanix.current_business_id() AND sultanix.current_permission() = 'roles.manage');
--> statement-breakpoint
CREATE POLICY role_permissions_delete ON public.role_permissions FOR DELETE TO sultanix_app
  USING (sultanix.context_valid() AND business_id = sultanix.current_business_id() AND sultanix.current_permission() = 'roles.manage');
--> statement-breakpoint

CREATE POLICY customers_read ON public.customers FOR SELECT TO sultanix_app
  USING (sultanix.context_valid() AND business_id = sultanix.current_business_id() AND branch_id = sultanix.current_branch_id() AND sultanix.current_permission() = 'customers.read');
--> statement-breakpoint
CREATE POLICY customers_insert ON public.customers FOR INSERT TO sultanix_app
  WITH CHECK (sultanix.context_valid() AND business_id = sultanix.current_business_id() AND branch_id = sultanix.current_branch_id() AND sultanix.current_permission() = 'customers.write');
--> statement-breakpoint
CREATE POLICY customers_update ON public.customers FOR UPDATE TO sultanix_app
  USING (sultanix.context_valid() AND business_id = sultanix.current_business_id() AND branch_id = sultanix.current_branch_id() AND sultanix.current_permission() = 'customers.write')
  WITH CHECK (sultanix.context_valid() AND business_id = sultanix.current_business_id() AND branch_id = sultanix.current_branch_id() AND sultanix.current_permission() = 'customers.write');
--> statement-breakpoint
CREATE POLICY customers_delete ON public.customers FOR DELETE TO sultanix_app
  USING (sultanix.context_valid() AND business_id = sultanix.current_business_id() AND branch_id = sultanix.current_branch_id() AND sultanix.current_permission() = 'customers.write');
--> statement-breakpoint

CREATE POLICY employees_read ON public.employees FOR SELECT TO sultanix_app
  USING (sultanix.context_valid() AND business_id = sultanix.current_business_id() AND branch_id = sultanix.current_branch_id() AND sultanix.current_permission() = 'employees.read');
--> statement-breakpoint
CREATE POLICY employees_insert ON public.employees FOR INSERT TO sultanix_app
  WITH CHECK (sultanix.context_valid() AND business_id = sultanix.current_business_id() AND branch_id = sultanix.current_branch_id() AND sultanix.current_permission() = 'employees.write');
--> statement-breakpoint
CREATE POLICY employees_update ON public.employees FOR UPDATE TO sultanix_app
  USING (sultanix.context_valid() AND business_id = sultanix.current_business_id() AND branch_id = sultanix.current_branch_id() AND sultanix.current_permission() = 'employees.write')
  WITH CHECK (sultanix.context_valid() AND business_id = sultanix.current_business_id() AND branch_id = sultanix.current_branch_id() AND sultanix.current_permission() = 'employees.write');
--> statement-breakpoint
CREATE POLICY employees_delete ON public.employees FOR DELETE TO sultanix_app
  USING (sultanix.context_valid() AND business_id = sultanix.current_business_id() AND branch_id = sultanix.current_branch_id() AND sultanix.current_permission() = 'employees.write');
--> statement-breakpoint

CREATE POLICY inventory_read ON public.inventory_items FOR SELECT TO sultanix_app
  USING (sultanix.context_valid() AND business_id = sultanix.current_business_id() AND branch_id = sultanix.current_branch_id() AND sultanix.current_permission() = 'inventory.read');
--> statement-breakpoint
CREATE POLICY inventory_insert ON public.inventory_items FOR INSERT TO sultanix_app
  WITH CHECK (sultanix.context_valid() AND business_id = sultanix.current_business_id() AND branch_id = sultanix.current_branch_id() AND sultanix.current_permission() = 'inventory.write');
--> statement-breakpoint
CREATE POLICY inventory_update ON public.inventory_items FOR UPDATE TO sultanix_app
  USING (sultanix.context_valid() AND business_id = sultanix.current_business_id() AND branch_id = sultanix.current_branch_id() AND sultanix.current_permission() = 'inventory.write')
  WITH CHECK (sultanix.context_valid() AND business_id = sultanix.current_business_id() AND branch_id = sultanix.current_branch_id() AND sultanix.current_permission() = 'inventory.write');
--> statement-breakpoint
CREATE POLICY inventory_delete ON public.inventory_items FOR DELETE TO sultanix_app
  USING (sultanix.context_valid() AND business_id = sultanix.current_business_id() AND branch_id = sultanix.current_branch_id() AND sultanix.current_permission() = 'inventory.write');
--> statement-breakpoint

CREATE POLICY finance_read ON public.financial_records FOR SELECT TO sultanix_app
  USING (sultanix.context_valid() AND business_id = sultanix.current_business_id() AND branch_id = sultanix.current_branch_id() AND sultanix.current_permission() = 'finance.read');
--> statement-breakpoint
CREATE POLICY finance_insert ON public.financial_records FOR INSERT TO sultanix_app
  WITH CHECK (sultanix.context_valid() AND business_id = sultanix.current_business_id() AND branch_id = sultanix.current_branch_id() AND sultanix.current_permission() = 'finance.write');
--> statement-breakpoint
CREATE POLICY finance_update ON public.financial_records FOR UPDATE TO sultanix_app
  USING (sultanix.context_valid() AND business_id = sultanix.current_business_id() AND branch_id = sultanix.current_branch_id() AND sultanix.current_permission() = 'finance.write')
  WITH CHECK (sultanix.context_valid() AND business_id = sultanix.current_business_id() AND branch_id = sultanix.current_branch_id() AND sultanix.current_permission() = 'finance.write');
--> statement-breakpoint
CREATE POLICY finance_delete ON public.financial_records FOR DELETE TO sultanix_app
  USING (sultanix.context_valid() AND business_id = sultanix.current_business_id() AND branch_id = sultanix.current_branch_id() AND sultanix.current_permission() = 'finance.write');
--> statement-breakpoint

CREATE POLICY audit_events_read ON public.audit_events FOR SELECT TO sultanix_app
  USING (sultanix.context_valid() AND business_id = sultanix.current_business_id()
    AND (branch_id IS NULL OR branch_id = sultanix.current_branch_id())
    AND sultanix.current_permission() = 'audit.read');
--> statement-breakpoint
CREATE POLICY audit_events_insert ON public.audit_events FOR INSERT TO sultanix_app
  WITH CHECK (sultanix.context_valid() AND business_id = sultanix.current_business_id()
    AND (branch_id IS NULL OR branch_id = sultanix.current_branch_id())
    AND actor_user_id = sultanix.current_user_id()
    AND sultanix.current_permission() IN (
      'business.manage', 'branch.manage', 'membership.manage', 'roles.manage',
      'sales.write', 'customers.write', 'employees.write', 'inventory.write', 'finance.write'
    ));
--> statement-breakpoint

-- Runtime grants are deliberately explicit. In particular, audit has no UPDATE,
-- DELETE, or TRUNCATE privilege and global identity/catalog tables are inaccessible.
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
--> statement-breakpoint
REVOKE ALL ON ALL TABLES IN SCHEMA sultanix FROM PUBLIC;
--> statement-breakpoint
REVOKE ALL ON public.users, public.user_identities, public.permissions FROM sultanix_app;
--> statement-breakpoint
REVOKE ALL ON sultanix.context_signing_keys FROM sultanix_app;
--> statement-breakpoint
REVOKE UPDATE, DELETE, TRUNCATE ON public.audit_events FROM sultanix_app;
--> statement-breakpoint
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
--> statement-breakpoint
GRANT SELECT, INSERT, UPDATE, DELETE ON public.businesses, public.branches, public.roles,
  public.role_permissions, public.business_memberships, public.branch_memberships,
  public.customers, public.employees, public.inventory_items, public.financial_records
  TO sultanix_app;
--> statement-breakpoint
GRANT SELECT, INSERT ON public.audit_events TO sultanix_app;
--> statement-breakpoint
GRANT EXECUTE ON FUNCTION sultanix.context_claim(integer),
  sultanix.current_business_id(), sultanix.current_branch_id(),
  sultanix.current_permission() TO sultanix_app;
--> statement-breakpoint
SET ROLE sultanix_context_owner;
--> statement-breakpoint
GRANT EXECUTE ON FUNCTION sultanix.context_valid(), sultanix.current_user_id(),
  sultanix.authorize_tenant_context(text, text, text) TO sultanix_app;
--> statement-breakpoint
RESET ROLE;
--> statement-breakpoint
SET ROLE sultanix_migrator;
--> statement-breakpoint
REVOKE ALL ON FUNCTION sultanix.reject_audit_event_mutation() FROM PUBLIC;
--> statement-breakpoint

CREATE OR REPLACE FUNCTION sultanix.reject_audit_truncate() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, sultanix
AS $$
BEGIN
  RAISE EXCEPTION 'audit events are append-only' USING ERRCODE = '42501';
END;
$$;
--> statement-breakpoint
CREATE TRIGGER audit_events_no_truncate
  BEFORE TRUNCATE ON public.audit_events
  FOR EACH STATEMENT EXECUTE FUNCTION sultanix.reject_audit_truncate();
--> statement-breakpoint
REVOKE ALL ON FUNCTION sultanix.reject_audit_truncate() FROM PUBLIC;
--> statement-breakpoint
GRANT EXECUTE ON FUNCTION sultanix.reject_audit_truncate() TO sultanix_app;
--> statement-breakpoint

-- Deliberate ownership and privilege boundary: migration principal owns table DDL;
-- the non-login context owner owns only SECURITY DEFINER verifier/authorizer functions.
ALTER FUNCTION sultanix.reject_audit_truncate() OWNER TO sultanix_migrator;
--> statement-breakpoint
