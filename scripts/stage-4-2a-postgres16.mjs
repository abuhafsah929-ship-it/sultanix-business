import { createHmac, randomBytes, randomUUID } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { spawnSync } from 'node:child_process'
import { resolve } from 'node:path'
import postgres from 'postgres'
import { TENANT_TABLE_INVENTORY } from './tenant-policy-contract.mjs'

const databaseName = 'sultanix_stage42a'
const issuer = 'https://stage42a.synthetic.invalid'
const tenantLogin = 'sultanix_stage42a_tenant_login'
const authLogin = 'sultanix_stage42a_auth_login'
const migrationLogin = 'sultanix_stage42a_migration_login'

function assert(condition, message) {
  if (!condition) throw new Error(message)
}

function pass(message) {
  console.log(`PASS: ${message}`)
}

function mask(value) {
  if (value) process.stdout.write(`::add-mask::${value}\n`)
}

function makeUrl(user, password, database) {
  const url = new URL(`postgresql://${encodeURIComponent(user)}@postgres:5432/${database}`)
  url.password = password
  return url.toString()
}

function makePassword() {
  return randomBytes(32).toString('hex')
}

async function expectDenied(label, action, pattern) {
  let failure
  try {
    await action()
  } catch (error) {
    failure = error
  }
  assert(failure, `${label}: expected PostgreSQL to reject the operation`)
  if (pattern && !pattern.test(String(failure.message))) {
    throw new Error(`${label}: rejected for an unexpected reason (${failure.message})`)
  }
  pass(label)
}

function run(command, args, env) {
  const result = spawnSync(command, args, {
    cwd: process.cwd(),
    env,
    stdio: 'inherit',
  })
  if (result.error) throw result.error
  if (result.status !== 0) {
    throw new Error(`${command} ${args.join(' ')} failed with status ${result.status ?? 'unknown'}.`)
  }
}

async function provision({ bootstrapUrl, passwords }) {
  const admin = postgres(bootstrapUrl, { max: 1, connect_timeout: 10, prepare: false })
  try {
    const [server] = await admin`
      SELECT current_setting('server_version_num')::integer AS version_num,
        current_setting('server_version') AS version,
        inet_server_addr()::text AS address,
        inet_server_port() AS port
    `
    assert(server && server.version_num >= 160000 && server.version_num < 170000,
      `Expected PostgreSQL 16.x, received ${server?.version ?? 'no server response'}.`)
    const privateAddress = typeof server.address === 'string'
      && (/^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)/.test(server.address)
        || /^(fc|fd)[0-9a-f:]*$/i.test(server.address))
    assert(privateAddress, `Expected a private service-network address, received ${server.address ?? 'NULL'}.`)
    pass(`Connected to PostgreSQL ${server.version} over the private service network`)

    const p = passwords
    await admin.unsafe(`
      CREATE ROLE sultanix_app NOLOGIN INHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION;
      CREATE ROLE sultanix_auth_app NOLOGIN INHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION;
      CREATE ROLE sultanix_context_owner NOLOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION;
      CREATE ROLE sultanix_migrator NOLOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION;
      CREATE ROLE ${tenantLogin} LOGIN INHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION PASSWORD '${p.tenant}';
      CREATE ROLE ${authLogin} LOGIN INHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION PASSWORD '${p.auth}';
      CREATE ROLE ${migrationLogin} LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION PASSWORD '${p.migration}';
      GRANT sultanix_app TO ${tenantLogin} WITH INHERIT TRUE, SET FALSE;
      GRANT sultanix_auth_app TO ${authLogin} WITH INHERIT TRUE, SET FALSE;
      GRANT sultanix_migrator TO ${migrationLogin} WITH INHERIT FALSE, SET TRUE;
      GRANT sultanix_context_owner TO sultanix_migrator WITH INHERIT FALSE, SET TRUE;
    `)
    await admin.unsafe(`CREATE DATABASE ${databaseName} OWNER postgres`)
    await admin.unsafe(`REVOKE CREATE ON DATABASE ${databaseName} FROM PUBLIC`)
    await admin.unsafe(`GRANT CREATE ON DATABASE ${databaseName} TO sultanix_migrator`)
    pass('Created isolated database roles and the documented PostgreSQL 16 membership graph')
  } finally {
    await admin.end({ timeout: 5 })
  }

  const targetAdminUrl = makeUrl('postgres', process.env.STAGE42A_ADMIN_PASSWORD, databaseName)
  const targetAdmin = postgres(targetAdminUrl, { max: 1, connect_timeout: 10, prepare: false })
  try {
    await targetAdmin.unsafe('REVOKE CREATE ON SCHEMA public FROM PUBLIC')
    await targetAdmin.unsafe('GRANT USAGE, CREATE ON SCHEMA public TO sultanix_migrator')
  } finally {
    await targetAdmin.end({ timeout: 5 })
  }
  pass('Restricted database/schema DDL to the migrator role')
}

async function verifyTenantOwnership() {
  const adminUrl = makeUrl('postgres', process.env.STAGE42A_ADMIN_PASSWORD, databaseName)
  const admin = postgres(adminUrl, { max: 1, connect_timeout: 10, prepare: false })
  try {
    const relations = await admin`
      SELECT n.nspname || '.' || c.relname AS object_name, c.relowner::regrole::text AS owner
      FROM pg_catalog.pg_class c
      JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
      WHERE (n.nspname = 'public' AND c.relkind = 'r')
         OR (n.nspname = 'sultanix' AND c.relname = 'context_signing_keys' AND c.relkind = 'r')
      ORDER BY object_name
    `
    const actual = relations.map((row) => row.object_name).sort()
    const expected = [...TENANT_TABLE_INVENTORY].sort()
    assert(JSON.stringify(actual) === JSON.stringify(expected),
      'Live tenant table inventory differs from the reviewed tenant policy contract.')
    assert(relations.every((row) => row.owner === 'sultanix_migrator'),
      'A tenant table is not owned by sultanix_migrator.')
    const [schema] = await admin`
      SELECT nspowner::regrole::text AS owner FROM pg_catalog.pg_namespace WHERE nspname = 'sultanix'
    `
    assert(schema?.owner === 'sultanix_migrator', 'The sultanix schema is not owned by sultanix_migrator.')
  } finally {
    await admin.end({ timeout: 5 })
  }
  pass('Actual tenant schema and all tenant tables have exact inventory and migrator ownership')
}

async function migrateAndAudit({ passwords }) {
  const migrationUrl = makeUrl(migrationLogin, passwords.migration, databaseName)
  const tenantUrl = makeUrl(tenantLogin, passwords.tenant, databaseName)
  const authUrl = makeUrl(authLogin, passwords.auth, databaseName)
  const auditUrl = makeUrl('postgres', process.env.STAGE42A_ADMIN_PASSWORD, databaseName)

  const migrationEnv = { ...process.env, MIGRATION_DATABASE_URL: migrationUrl }
  for (const name of [
    'DATABASE_URL', 'BETTER_AUTH_DATABASE_URL', 'AUTH_ROLE_AUDIT_DATABASE_URL',
    'STAGE42A_ADMIN_PASSWORD',
  ]) delete migrationEnv[name]
  run('npm', ['run', 'db:migrate'], migrationEnv)
  pass('Applied numbered migrations through the guarded migration LOGIN and transactional postconditions')

  const auditEnv = {
    ...process.env,
    DATABASE_URL: tenantUrl,
    BETTER_AUTH_DATABASE_URL: authUrl,
    AUTH_ROLE_AUDIT_DATABASE_URL: auditUrl,
  }
  delete auditEnv.MIGRATION_DATABASE_URL
  delete auditEnv.STAGE42A_ADMIN_PASSWORD
  run(process.execPath, ['scripts/verify-auth-runtime-role.mjs'], auditEnv)
  pass('Existing live catalog auditor accepted runtime role separation, ownership, grants, RLS, policies, indexes, and SECURITY DEFINER ACLs')
  await verifyTenantOwnership()
}

async function seedSyntheticTenant({ passwords, keyId, signingKey }) {
  const adminUrl = makeUrl('postgres', process.env.STAGE42A_ADMIN_PASSWORD, databaseName)
  const admin = postgres(adminUrl, { max: 1, connect_timeout: 10, prepare: false })
  const fixtures = {
    user: randomUUID(),
    businessA: randomUUID(),
    businessB: randomUUID(),
    branchA1: randomUUID(),
    branchA2: randomUUID(),
    branchB1: randomUUID(),
    roleA: randomUUID(),
    roleB: randomUUID(),
    membershipA: randomUUID(),
    membershipB: randomUUID(),
    customerA1: randomUUID(),
    customerA2: randomUUID(),
    customerB1: randomUUID(),
  }
  const subject = `stage42a-owner-${randomUUID()}`
  const requestedPermissions = ['audit.read', 'business.read', 'branch.read', 'customers.read', 'customers.write']

  try {
    await admin.begin(async (tx) => {
      const available = await tx`
        SELECT code FROM public.permissions WHERE code = ANY(${requestedPermissions})
      `
      assert(available.length === requestedPermissions.length,
        'Migration seed is missing one or more permissions required by the live security test.')

      await tx`INSERT INTO public.users (id, display_name) VALUES (${fixtures.user}, 'Synthetic Stage 4.2A Owner')`
      await tx`INSERT INTO public.user_identities (user_id, issuer, subject)
        VALUES (${fixtures.user}, ${issuer}, ${subject})`
      await tx`INSERT INTO public.businesses (id, display_name, default_currency) VALUES
        (${fixtures.businessA}, 'Synthetic Stage 4.2A Business A', 'NGN'),
        (${fixtures.businessB}, 'Synthetic Stage 4.2A Business B', 'USD')`
      await tx`INSERT INTO public.branches (id, business_id, code, name) VALUES
        (${fixtures.branchA1}, ${fixtures.businessA}, 'A-1', 'Synthetic A branch one'),
        (${fixtures.branchA2}, ${fixtures.businessA}, 'A-2', 'Synthetic A branch two'),
        (${fixtures.branchB1}, ${fixtures.businessB}, 'B-1', 'Synthetic B branch one')`
      await tx`INSERT INTO public.roles (id, business_id, name, system_key, is_built_in) VALUES
        (${fixtures.roleA}, ${fixtures.businessA}, 'Synthetic Owner A', 'owner', true),
        (${fixtures.roleB}, ${fixtures.businessB}, 'Synthetic Owner B', 'owner', true)`
      await tx`INSERT INTO public.business_memberships (id, business_id, user_id, role_id, status) VALUES
        (${fixtures.membershipA}, ${fixtures.businessA}, ${fixtures.user}, ${fixtures.roleA}, 'active'),
        (${fixtures.membershipB}, ${fixtures.businessB}, ${fixtures.user}, ${fixtures.roleB}, 'active')`
      await tx`INSERT INTO public.branch_memberships (business_id, branch_id, membership_id, status) VALUES
        (${fixtures.businessA}, ${fixtures.branchA1}, ${fixtures.membershipA}, 'active'),
        (${fixtures.businessA}, ${fixtures.branchA2}, ${fixtures.membershipA}, 'active'),
        (${fixtures.businessB}, ${fixtures.branchB1}, ${fixtures.membershipB}, 'active')`
      for (const [businessId, roleId] of [
        [fixtures.businessA, fixtures.roleA],
        [fixtures.businessB, fixtures.roleB],
      ]) {
        for (const permission of requestedPermissions) {
          await tx`INSERT INTO public.role_permissions (business_id, role_id, permission_code)
            VALUES (${businessId}, ${roleId}, ${permission})`
        }
      }
      await tx`INSERT INTO public.customers (id, business_id, branch_id, display_name) VALUES
        (${fixtures.customerA1}, ${fixtures.businessA}, ${fixtures.branchA1}, 'Synthetic customer A-1'),
        (${fixtures.customerA2}, ${fixtures.businessA}, ${fixtures.branchA2}, 'Synthetic customer A-2'),
        (${fixtures.customerB1}, ${fixtures.businessB}, ${fixtures.branchB1}, 'Synthetic customer B-1')`
      await tx`INSERT INTO public.audit_events
        (business_id, branch_id, actor_user_id, event_key, resource_type) VALUES
        (${fixtures.businessA}, ${fixtures.branchA1}, ${fixtures.user}, 'stage42a.branch.a1', 'synthetic'),
        (${fixtures.businessA}, ${fixtures.branchA2}, ${fixtures.user}, 'stage42a.branch.a2', 'synthetic'),
        (${fixtures.businessB}, ${fixtures.branchB1}, ${fixtures.user}, 'stage42a.branch.b1', 'synthetic'),
        (${fixtures.businessA}, NULL, ${fixtures.user}, 'stage42a.branchless', 'synthetic')`
      await tx`INSERT INTO sultanix.context_signing_keys (key_id, secret)
        VALUES (${keyId}, ${signingKey})`
    })
  } finally {
    await admin.end({ timeout: 5 })
  }
  pass('Seeded only generated synthetic businesses, branches, memberships, permissions, audit rows, and signing key')
  return { fixtures, subject }
}

function signedProof({ signingKey, keyId, subject, businessId, branchId, permission }) {
  const issuedAt = Date.now()
  const payload = JSON.stringify([
    1, issuer, subject, businessId, branchId, permission,
    issuedAt, issuedAt + 30_000, randomUUID(),
  ])
  const signature = createHmac('sha256', signingKey).update(payload, 'utf8').digest('hex')
  return { keyId, payload, signature }
}

async function authorize(tx, context) {
  const proof = signedProof(context)
  const [result] = await tx`
    SELECT sultanix.authorize_tenant_context(${proof.keyId}, ${proof.payload}, ${proof.signature}) AS user_id
  `
  assert(result?.user_id, 'authorize_tenant_context did not return the synthetic owner identity')
  return result.user_id
}

async function verifyRuntimeBehavior({ passwords, keyId, signingKey, fixtures, subject }) {
  const tenantUrl = makeUrl(tenantLogin, passwords.tenant, databaseName)
  const authUrl = makeUrl(authLogin, passwords.auth, databaseName)
  const tenant = postgres(tenantUrl, { max: 1, connect_timeout: 10, idle_timeout: 0, prepare: false })
  const auth = postgres(authUrl, { max: 1, connect_timeout: 10, idle_timeout: 0, prepare: false })
  const admin = postgres(makeUrl('postgres', process.env.STAGE42A_ADMIN_PASSWORD, databaseName), {
    max: 1, connect_timeout: 10, prepare: false,
  })
  try {
    const [tenantIdentity] = await tenant`SELECT session_user::text AS login, current_user::text AS active_role`
    assert(tenantIdentity.login === tenantLogin && tenantIdentity.active_role === tenantLogin,
      'Tenant connection did not authenticate as its distinct runtime LOGIN.')
    const [authIdentity] = await auth`SELECT session_user::text AS login, current_user::text AS active_role`
    assert(authIdentity.login === authLogin && authIdentity.active_role === authLogin,
      'Auth connection did not authenticate as its distinct runtime LOGIN.')
    pass('Authenticated with distinct tenant and auth LOGIN roles')

    await expectDenied('Tenant runtime cannot assume migration role', () => tenant.unsafe('SET ROLE sultanix_migrator'), /permission denied to set role|not a member|cannot set role/i)
    await expectDenied('Tenant runtime cannot assume context-owner role', () => tenant.unsafe('SET ROLE sultanix_context_owner'), /permission denied to set role|not a member|cannot set role/i)
    await expectDenied('Auth runtime cannot assume tenant role', () => auth.unsafe('SET ROLE sultanix_app'), /permission denied to set role|not a member|cannot set role/i)

    await auth.begin(async (tx) => {
      const authUserId = `stage42a-${randomUUID()}`
      const email = `${randomUUID()}@synthetic.invalid`
      await tx`INSERT INTO auth."user" (id, name, email) VALUES (${authUserId}, 'Synthetic Auth User', ${email})`
      const rows = await tx`SELECT id FROM auth."user" WHERE id = ${authUserId}`
      assert(rows.length === 1, 'Auth runtime could not use its approved auth-table DML policy.')
    })
    await expectDenied('Auth runtime cannot read tenant identity tables', () => auth`SELECT id FROM public.users`, /permission denied/i)
    await expectDenied('Tenant runtime cannot read auth tables', () => tenant`SELECT id FROM auth."user"`, /permission denied/i)
    pass('Auth runtime has its isolated auth-table access and no tenant-table path')

    const noContext = await tenant.begin(async (tx) => {
      const rows = await tx`SELECT display_name FROM public.customers ORDER BY display_name`
      return rows.map((row) => row.display_name)
    })
    assert(noContext.length === 0, 'Tenant rows were visible without a valid transaction context.')
    pass('Missing context fails closed with no tenant rows visible')

    const forgedContext = await tenant.begin(async (tx) => {
      await tx`SELECT set_config('sultanix.context_key_id', 'not-a-real-key', true),
        set_config('sultanix.context_payload', '[]', true),
        set_config('sultanix.context_signature', '00', true)`
      const rows = await tx`SELECT display_name FROM public.customers`
      return rows.length
    })
    assert(forgedContext === 0, 'Forged custom GUC values exposed tenant rows.')
    pass('Forged caller-controlled context fails closed')
    await expectDenied('Invalid HMAC proof fails authorization closed', () => tenant.begin(async (tx) => {
      const proof = signedProof({
        signingKey, keyId, subject,
        businessId: fixtures.businessA, branchId: fixtures.branchA1, permission: 'customers.read',
      })
      const invalidSignature = `${proof.signature[0] === '0' ? '1' : '0'}${proof.signature.slice(1)}`
      await tx`SELECT sultanix.authorize_tenant_context(${proof.keyId}, ${proof.payload}, ${invalidSignature})`
    }), /invalid tenant context proof/i)

    const readBranch = async (businessId, branchId) => tenant.begin(async (tx) => {
      await authorize(tx, { signingKey, keyId, subject, businessId, branchId, permission: 'customers.read' })
      const rows = await tx`SELECT display_name FROM public.customers ORDER BY display_name`
      return rows.map((row) => row.display_name)
    })
    assert(JSON.stringify(await readBranch(fixtures.businessA, fixtures.branchA1))
      === JSON.stringify(['Synthetic customer A-1']), 'Business A/branch A-1 read crossed a branch or business boundary.')
    assert(JSON.stringify(await readBranch(fixtures.businessA, fixtures.branchA2))
      === JSON.stringify(['Synthetic customer A-2']), 'Business A/branch A-2 read crossed a branch or business boundary.')
    assert(JSON.stringify(await readBranch(fixtures.businessB, fixtures.branchB1))
      === JSON.stringify(['Synthetic customer B-1']), 'Business B/branch B-1 read crossed a business boundary.')
    pass('Signed contexts enforce cross-business and cross-branch isolation')

    await expectDenied('Cross-business/branch-mismatched authorization is denied', () => tenant.begin(async (tx) => {
      await authorize(tx, {
        signingKey, keyId, subject,
        businessId: fixtures.businessA, branchId: fixtures.branchB1, permission: 'customers.read',
      })
    }), /tenant access denied/i)
    await expectDenied('Read permission cannot insert tenant data', () => tenant.begin(async (tx) => {
      await authorize(tx, {
        signingKey, keyId, subject,
        businessId: fixtures.businessA, branchId: fixtures.branchA1, permission: 'customers.read',
      })
      await tx`INSERT INTO public.customers (business_id, branch_id, display_name)
        VALUES (${fixtures.businessA}, ${fixtures.branchA1}, 'must-not-insert-under-read')`
    }), /row-level security/i)

    const writtenCustomer = `stage42a-write-${randomUUID()}`
    await tenant.begin(async (tx) => {
      await authorize(tx, {
        signingKey, keyId, subject,
        businessId: fixtures.businessA, branchId: fixtures.branchA1, permission: 'customers.write',
      })
      await tx`INSERT INTO public.customers (business_id, branch_id, display_name)
        VALUES (${fixtures.businessA}, ${fixtures.branchA1}, ${writtenCustomer})`
      const cannotRead = await tx`SELECT id FROM public.customers WHERE display_name = ${writtenCustomer}`
      assert(cannotRead.length === 0, 'Write-only context unexpectedly received customer SELECT access.')
    })
    const writtenRows = await admin`SELECT id FROM public.customers WHERE display_name = ${writtenCustomer}`
    assert(writtenRows.length === 1, 'Authorized customer write did not persist.')
    pass('Write capability is positive for writes and does not imply reads')

    const auditReadRows = await tenant.begin(async (tx) => {
      await authorize(tx, {
        signingKey, keyId, subject,
        businessId: fixtures.businessA, branchId: fixtures.branchA1, permission: 'audit.read',
      })
      return tx`SELECT event_key FROM public.audit_events ORDER BY event_key`
    })
    const auditKeys = auditReadRows.map((row) => row.event_key)
    assert(JSON.stringify(auditKeys) === JSON.stringify(['stage42a.branch.a1', 'stage42a.branchless']),
      'audit.read did not enforce business/branch scoping while permitting branchless events.')
    await expectDenied('Audit read permission cannot write audit rows', () => tenant.begin(async (tx) => {
      await authorize(tx, {
        signingKey, keyId, subject,
        businessId: fixtures.businessA, branchId: fixtures.branchA1, permission: 'audit.read',
      })
      await tx`INSERT INTO public.audit_events
        (business_id, branch_id, actor_user_id, event_key, resource_type)
        VALUES (${fixtures.businessA}, ${fixtures.branchA1}, ${fixtures.user}, 'stage42a.denied.audit.read.insert', 'synthetic')`
    }), /row-level security/i)

    const insertedAuditKey = `stage42a.write.${randomUUID()}`
    await tenant.begin(async (tx) => {
      await authorize(tx, {
        signingKey, keyId, subject,
        businessId: fixtures.businessA, branchId: fixtures.branchA1, permission: 'customers.write',
      })
      await tx`INSERT INTO public.audit_events
        (business_id, branch_id, actor_user_id, event_key, resource_type)
        VALUES (${fixtures.businessA}, ${fixtures.branchA1}, ${fixtures.user}, ${insertedAuditKey}, 'synthetic')`
      const invisibleToWriteOnly = await tx`SELECT event_key FROM public.audit_events WHERE event_key = ${insertedAuditKey}`
      assert(invisibleToWriteOnly.length === 0, 'Audit write capability unexpectedly implied audit.read.')
    })
    const [auditRow] = await admin`SELECT id FROM public.audit_events WHERE event_key = ${insertedAuditKey}`
    assert(auditRow?.id, 'Authorized audit append did not persist.')

    await expectDenied('Tenant runtime cannot UPDATE append-only audit events', () => tenant.begin(async (tx) => {
      await authorize(tx, {
        signingKey, keyId, subject,
        businessId: fixtures.businessA, branchId: fixtures.branchA1, permission: 'customers.write',
      })
      await tx`UPDATE public.audit_events SET event_key = 'stage42a.tampered' WHERE id = ${auditRow.id}`
    }), /permission denied/i)
    await expectDenied('Tenant runtime cannot DELETE append-only audit events', () => tenant.begin(async (tx) => {
      await authorize(tx, {
        signingKey, keyId, subject,
        businessId: fixtures.businessA, branchId: fixtures.branchA1, permission: 'customers.write',
      })
      await tx`DELETE FROM public.audit_events WHERE id = ${auditRow.id}`
    }), /permission denied/i)
    await expectDenied('Tenant runtime cannot TRUNCATE audit events', () => tenant.unsafe('TRUNCATE public.audit_events'), /permission denied/i)
    await expectDenied('Audit UPDATE trigger rejects even privileged mutation', () => admin`UPDATE public.audit_events SET event_key = 'stage42a.tampered' WHERE id = ${auditRow.id}`, /audit events are append-only/i)
    await expectDenied('Audit DELETE trigger rejects even privileged mutation', () => admin`DELETE FROM public.audit_events WHERE id = ${auditRow.id}`, /audit events are append-only/i)
    await expectDenied('Audit TRUNCATE trigger rejects even privileged truncation', () => admin.unsafe('TRUNCATE public.audit_events'), /audit events are append-only/i)
    pass('Audit appends, reads, and immutable UPDATE/DELETE/TRUNCATE boundaries behave as designed')

    const rolledBackName = `stage42a-rollback-${randomUUID()}`
    try {
      await tenant.begin(async (tx) => {
        await authorize(tx, {
          signingKey, keyId, subject,
          businessId: fixtures.businessA, branchId: fixtures.branchA1, permission: 'customers.write',
        })
        await tx`INSERT INTO public.customers (business_id, branch_id, display_name)
          VALUES (${fixtures.businessA}, ${fixtures.branchA1}, ${rolledBackName})`
        throw new Error('synthetic transaction rollback marker')
      })
    } catch (error) {
      assert(error.message === 'synthetic transaction rollback marker', 'Unexpected failure during rollback test.')
    }
    const rolledBack = await admin`SELECT id FROM public.customers WHERE display_name = ${rolledBackName}`
    assert(rolledBack.length === 0, 'A rolled-back tenant transaction left data behind.')
    pass('Tenant transaction rollback left no committed data')

    const firstPid = await tenant.begin(async (tx) => {
      await authorize(tx, {
        signingKey, keyId, subject,
        businessId: fixtures.businessA, branchId: fixtures.branchA1, permission: 'customers.read',
      })
      const [row] = await tx`SELECT pg_backend_pid() AS pid`
      const [visible] = await tx`SELECT count(*)::integer AS count FROM public.customers`
      assert(visible.count === 2, 'Authorized A-1 transaction did not see exactly its scoped rows.')
      return row.pid
    })
    const second = await tenant.begin(async (tx) => {
      const [row] = await tx`SELECT pg_backend_pid() AS pid`
      const [visible] = await tx`SELECT count(*)::integer AS count FROM public.customers`
      return { pid: row.pid, count: visible.count }
    })
    assert(second.pid === firstPid, 'Connection pool did not reuse the one configured PostgreSQL backend.')
    assert(second.count === 0, 'Transaction-local signed context leaked into the next pooled transaction.')
    pass('Transaction-local context clears on the same reused pooled connection')
  } finally {
    await tenant.end({ timeout: 5 })
    await auth.end({ timeout: 5 })
    await admin.end({ timeout: 5 })
  }
}

async function verifyPostconditionRollback({ passwords }) {
  const migrationUrl = makeUrl(migrationLogin, passwords.migration, databaseName)
  const migration = postgres(migrationUrl, { max: 1, connect_timeout: 10, prepare: false })
  const admin = postgres(makeUrl('postgres', process.env.STAGE42A_ADMIN_PASSWORD, databaseName), {
    max: 1, connect_timeout: 10, prepare: false,
  })
  try {
    const migrationSql = await readFile(resolve('drizzle/0004_auth-isolated-storage.sql'), 'utf8')
    const start = migrationSql.indexOf('DO $auth_postcondition$')
    const end = migrationSql.indexOf('$auth_postcondition$;', start)
    assert(start >= 0 && end > start, 'Could not locate migration 0004 transactional postcondition block.')
    const postcondition = migrationSql.slice(start, end + '$auth_postcondition$;'.length)

    await expectDenied('Real PostgreSQL unique-index postcondition rejects a non-unique replacement and rolls back', () =>
      migration.begin(async (tx) => {
        await tx`SET LOCAL ROLE sultanix_migrator`
        await tx.unsafe('DROP INDEX auth.auth_user_email_uidx')
        await tx.unsafe('CREATE INDEX auth_user_email_uidx ON auth."user" ("email")')
        await tx.unsafe(postcondition)
      }), /unique-index inventory/i)
    const [restored] = await admin`
      SELECT ix.indisunique AS is_unique
      FROM pg_catalog.pg_index ix
      JOIN pg_catalog.pg_class index_class ON index_class.oid = ix.indexrelid
      JOIN pg_catalog.pg_namespace n ON n.oid = index_class.relnamespace
      WHERE n.nspname = 'auth' AND index_class.relname = 'auth_user_email_uidx'
    `
    assert(restored?.is_unique === true, 'Failed postcondition did not roll back the attempted index replacement.')
    pass('Postcondition failure rolled back the real PostgreSQL catalog mutation')
  } finally {
    await migration.end({ timeout: 5 })
    await admin.end({ timeout: 5 })
  }
}

async function main() {
  const adminPassword = process.env.STAGE42A_ADMIN_PASSWORD
  assert(adminPassword && /^[A-Za-z0-9-]{16,}$/.test(adminPassword),
    'Workflow must provide its ephemeral bootstrap password; no repository secret is accepted.')
  mask(adminPassword)
  const passwords = {
    tenant: makePassword(),
    auth: makePassword(),
    migration: makePassword(),
  }
  const keyId = `stage42a-${randomUUID()}`
  const signingKey = randomBytes(32)
  for (const value of [...Object.values(passwords), keyId, signingKey.toString('hex')]) mask(value)

  const bootstrapUrl = makeUrl('postgres', adminPassword, 'postgres')
  await provision({ bootstrapUrl, passwords })
  await migrateAndAudit({ passwords })
  const synthetic = await seedSyntheticTenant({ passwords, keyId, signingKey })
  await verifyRuntimeBehavior({ passwords, keyId, signingKey, ...synthetic })
  await verifyPostconditionRollback({ passwords })
  console.log('PASS: Stage 4.2A real PostgreSQL 16 security validation completed with synthetic data only.')
}

main().catch((error) => {
  console.error(`FAIL: Stage 4.2A PostgreSQL validation: ${error instanceof Error ? error.message : 'unknown error'}`)
  process.exitCode = 1
})
