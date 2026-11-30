# Better Auth database-isolated foundation (Stage 4.2A)

## Scope and package compatibility

This stage installs Better Auth `1.7.29` as an exact npm dependency. The package metadata from the npm registry declares compatibility with React 18/19, `@tanstack/react-start` 1.x, Drizzle ORM `^0.45.2`, and Drizzle Kit `>=0.31.4`. The repository currently resolves React 19.3.1, TanStack React Start 1.170.0, Drizzle ORM 0.45.4, and Drizzle Kit 0.31.11. Better Auth 1.7.29 also publishes a React TanStack Start cookie integration and a PostgreSQL Drizzle adapter. Its peer constraints include all installed versions.

The exact package tarball was inspected before integration. Its default Drizzle models include `user`, `session`, `account`, and `verification`; database-backed rate limiting adds `rateLimit`. `src/server/auth/schema.test.ts` compares our auth schema fields against `getAuthTables` from the installed Better Auth package. This is version-sensitive; re-run compatibility and generated-migration review when upgrading.

## Not enabled yet

`getBetterAuth` is server-only and lazy. It requires a separate auth database URL and independent secret, enables database-backed sessions and rate-limit storage, and includes Better Auth's TanStack Start cookie plugin. It explicitly sets `emailAndPassword.enabled` to `false`. No auth API route is mounted; there are no login, registration, verification, or password-reset interfaces or reachable auth handlers. The existing private identity boundary remains unchanged and fail-closed. Do not interpret this package/configuration as working user authentication.

## Schema and generated migration

`schema.ts` declares Better Auth's default five tables under PostgreSQL schema `auth`: `user`, `account`, `session`, `verification`, and `rateLimit`. The account table may contain password hashes and OAuth tokens; verification values and session tokens are also sensitive. The Better Auth runtime is the only application role with table access. It receives no access to `public` tenant tables. The `sultanix_app` tenant role receives no `auth` schema/table access.

`drizzle/0004_auth-isolated-storage.sql` is generated from Drizzle schema definitions, then reviewed and extended with explicit role checks, `FORCE ROW LEVEL SECURITY`, role-targeted policies, grants, and revokes. Drizzle's schema snapshot does not represent all RLS policies or privilege/role graph requirements; the handwritten security SQL is therefore part of the migration and must be reviewed as code. It does not change existing tenant policies, functions, or tables. The `auth` schema migration requires a DBA-provisioned `sultanix_auth_app` group role before migration, analogous to the existing role prerequisites. Do not run migrations using an application runtime login.

`src/server/db/client.ts` continues to use `DATABASE_URL` only. `src/server/auth/database.ts` uses only `BETTER_AUTH_DATABASE_URL` and constructs a separate server-only pool. It never falls back to the tenant URL. Runtime database logins and membership graphs must be separately provisioned and inspected by an authorized DBA; a role name alone does not prove privilege isolation.

## Environment placeholders

See repository-root `.env.example`. All values are placeholders. Required Better Auth values are:

- `BETTER_AUTH_DATABASE_URL`: PostgreSQL URL for the auth runtime login only.
- `BETTER_AUTH_SECRET`: independently generated secret, minimum 32 bytes; use an approved secret store, not Git.
- `BETTER_AUTH_URL`: one canonical application origin.
- `BETTER_AUTH_TRUSTED_ORIGINS`: comma-separated explicit origins including the canonical base URL; no wildcard is accepted.

`DATABASE_URL` remains the separate SULTANIX tenant connection. Never reuse the tenant HMAC signing key as `BETTER_AUTH_SECRET`. Production origins must be HTTPS. Local HTTP is accepted only for loopback development origins.

## Runtime roles and fail-closed PostgreSQL verification

Provision `sultanix_auth_app` and `sultanix_app` as `NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION`. The actual auth runtime login must be a distinct `LOGIN INHERIT NOSUPERUSER NOBYPASSRLS` role, with no `CREATEROLE`, `CREATEDB`, or `REPLICATION`; its only membership path must be through `sultanix_auth_app`, without ADMIN OPTION. On PostgreSQL 16+, use `GRANT sultanix_auth_app TO auth_login WITH INHERIT TRUE, SET FALSE` (and the equivalent `sultanix_app` grant for the tenant login). On older PostgreSQL versions, membership INHERIT and SET behavior is coupled; group attributes and direct grants must still be tightly constrained. Neither runtime login may be a member of the other runtime group, `sultanix_context_owner`, `sultanix_migrator`, or another role. `sultanix_context_owner` and `sultanix_migrator` must be restricted NOLOGIN/NOINHERIT roles without elevated role attributes; the migrator-to-context-owner edge is SET-capable, non-inheriting, and has no ADMIN OPTION. The tenant runtime login must inherit only `sultanix_app` and have no path to the auth role. The NOLOGIN group role alone is not proof that the URL’s login is safe.

Before any auth runtime URL is deployed, an authorized DBA must run `scripts/verify-auth-runtime-role.mjs` against an isolated, non-production PostgreSQL target containing synthetic data; never point this procedure at production. Use three separately supplied connections: the actual `BETTER_AUTH_DATABASE_URL`, actual tenant `DATABASE_URL`, and a temporary controlled `AUTH_ROLE_AUDIT_DATABASE_URL` with catalog visibility sufficient to inspect `pg_authid` and `pg_auth_members`. The script uses read-only queries and checks each actual `session_user`/`current_user`, protected group LOGIN/SUPERUSER/BYPASSRLS/CREATEROLE/CREATEDB/REPLICATION attributes, recursive membership INHERIT/SET/ADMIN options, exact auth relations/types/indexes/policies/ACLs/default ACLs and ownership, RLS flags, and tenant LOGIN ownership/effective ACLs across protected schemas, relations, sequences, functions, and relevant type/extension objects. It fails closed on missing catalog visibility, unexpected objects or grants, extra membership paths, privilege drift, or mismatched database targets. Do not store the audit URL in the application environment or commit any real URL.

## Migration principal and ownership

`DATABASE_URL` and `BETTER_AUTH_DATABASE_URL` are runtime connections only. Migrations use a distinct `MIGRATION_DATABASE_URL` and the only approved command is `npm run db:migrate`. Provision the groups without SUPERUSER, BYPASSRLS, CREATEROLE, CREATEDB, or REPLICATION; make `sultanix_migrator` and `sultanix_context_owner` NOINHERIT. The migrator-to-owner edge must be SET-capable, non-inheriting, and without ADMIN OPTION. The dedicated migration LOGIN must be NOINHERIT and a member only of `sultanix_migrator`, without ADMIN OPTION. Do not grant `sultanix_context_owner` directly to the migration LOGIN or either runtime LOGIN. On PostgreSQL 16+, express the edge options explicitly; older versions couple the membership behavior to role INHERIT attributes:

```sql
CREATE ROLE sultanix_context_owner NOLOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION;
CREATE ROLE sultanix_migrator NOLOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION;
-- PostgreSQL 16+: omit ADMIN OPTION, allow SET but not INHERIT.
GRANT sultanix_context_owner TO sultanix_migrator WITH INHERIT FALSE, SET TRUE;
CREATE ROLE sultanix_migration_login LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION;
GRANT sultanix_migrator TO sultanix_migration_login;
-- PostgreSQL 16+ runtime memberships: INHERIT TRUE, SET FALSE, no ADMIN OPTION.
```

Use DBA-managed authentication for `sultanix_migration_login`; do not put its secret in the repository or application runtime. The runner checks the exact direct membership chain/options and performs SET ROLE to `sultanix_migrator`, then `sultanix_context_owner`, then restores `sultanix_migrator` before migrations. It uses one connection throughout. Migration 0001 validates protected group attributes; migration 0004 validates auth objects and ownership postconditions inside the migration transaction so failure rolls back. PostgreSQL membership and ACLs enforce the granted authority; the CLI guard does not prevent a credential holder from using SQL directly. Anyone holding the migration credential is a trusted migration operator. Keep it only in a protected, dedicated, preferably short-lived migration job. Do not use either runtime URL for DDL.

The auth group has `USAGE` on schema `auth`, DML only on the five auth tables, and matching forced-RLS policies needed by the single Better Auth service. It has no schema `CREATE`, `TRUNCATE`, sequence, or tenant-table privileges. The tenant group has no `auth` schema or table privileges. The auth group can read credential/session rows within its isolated auth schema as required by Better Auth; this is a privileged identity service and must be monitored accordingly.

## Security boundary and outstanding work

- PGlite did not provide reliable catalog evidence for default function ACL behavior. Migration 0004 now revokes PUBLIC function execution globally for objects created by `sultanix_migrator` (schema-specific REVOKE alone cannot cancel a global default grant) and scopes the intent to `auth`; the static regression test checks these SQL statements, not PostgreSQL's resulting `pg_default_acl`. The read-only runtime verifier also checks global and auth-scoped default ACLs. Verify on an isolated real PostgreSQL target by creating a synthetic function as the migrator and inspecting its ACL before deployment.
- The auth runtime database pool is separate, but the web server process will ultimately hold both database URLs; process compromise remains a trusted-application compromise. Secret isolation and deployment identity controls are still required.
- No identity mapping or Better Auth session verifier is implemented. `identity-boundary.ts` still rejects all identities. Stage 4.2B must privately verify a server-side Better Auth session before creating any branded identity.
- SULTANIX tenant memberships, branch grants, roles, and RLS remain authoritative; Better Auth records and client-visible claims grant no tenant access.
- No user mapping, membership provisioning, first Owner bootstrap, invitations, password interfaces, email sender, or real database role has been provisioned in this stage.
- PGlite can exercise schema and grants synthetically but cannot verify PostgreSQL LOGIN role membership, deployment secrets, production pooling, or infrastructure. Before production, validate the complete actual role-membership graph and table/function ownership on a disposable real PostgreSQL service. Never infer this from PGlite alone.
