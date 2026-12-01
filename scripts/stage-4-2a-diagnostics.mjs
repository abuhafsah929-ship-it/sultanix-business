import { appendFileSync } from 'node:fs'
import { constants as osConstants } from 'node:os'

export const DIAGNOSTIC_PHASE = Object.freeze({
  HARNESS_CONFIGURATION: 'harness.configuration',
  POSTGRES_CONNECTION: 'postgres.connection',
  ROLE_GRAPH: 'provision.role-graph',
  SCHEMA_DDL: 'provision.schema-ddl',
  MIGRATIONS: 'migration.apply',
  RUNTIME_CATALOG: 'runtime.catalog-audit',
  TENANT_OWNERSHIP: 'runtime.tenant-ownership',
  FIXTURE_SEED: 'runtime.fixture-seed',
  AUTH_ROLE_ISOLATION: 'runtime.auth-role-isolation',
  CONTEXT_FAIL_CLOSED: 'runtime.context-fail-closed',
  TENANT_ISOLATION: 'runtime.tenant-isolation',
  PERMISSION_BOUNDARIES: 'runtime.permission-boundaries',
  AUDIT_IMMUTABILITY: 'runtime.audit-immutability',
  TRANSACTION_ROLLBACK: 'runtime.transaction-rollback',
  POOL_CONTEXT_RESET: 'runtime.pool-context-reset',
  POSTCONDITION_ROLLBACK: 'migration.postcondition-rollback',
  VERIFIER_CONFIGURATION: 'verifier.configuration',
  VERIFIER_CONNECTIONS: 'verifier.connection-identity',
  VERIFIER_MEMBERSHIPS: 'verifier.role-memberships',
  VERIFIER_AUTH_CATALOG: 'verifier.auth-catalog',
  VERIFIER_TENANT_CATALOG: 'verifier.tenant-catalog',
})

export const DIAGNOSTIC_COMMAND = Object.freeze({
  DB_MIGRATE: 'db-migrate',
  RUNTIME_ROLE_VERIFIER: 'runtime-role-verifier',
})

export const DIAGNOSTIC_ASSERTION = Object.freeze({
  UNCLASSIFIED: 'diagnostic.unclassified',
  HARNESS_CONFIGURATION: 'harness.configuration',
  POSTGRES_CONNECTION: 'postgres.connect',
  POSTGRES_VERSION: 'postgres.version',
  POSTGRES_PRIVATE_NETWORK: 'postgres.private-network',
  ROLE_GRAPH: 'provision.role-graph',
  SCHEMA_DDL: 'provision.schema-ddl',
  MIGRATION_COMMAND: 'migration.command',
  RUNTIME_CATALOG: 'runtime.catalog-audit',
  TENANT_INVENTORY: 'runtime.tenant-inventory',
  FIXTURE_PERMISSIONS: 'runtime.fixture-permissions',
  AUTHORIZATION_CONTEXT: 'runtime.authorization-context',
  RUNTIME_IDENTITY: 'runtime.identity',
  AUTH_POLICY: 'runtime.auth-policy',
  NO_CONTEXT: 'runtime.no-context',
  FORGED_CONTEXT: 'runtime.forged-context',
  INVALID_PROOF: 'runtime.invalid-proof',
  BRANCH_ISOLATION: 'runtime.branch-isolation',
  WRITE_CAPABILITY: 'runtime.write-capability',
  AUDIT_SCOPE: 'runtime.audit-scope',
  AUDIT_APPEND: 'runtime.audit-append',
  AUDIT_IMMUTABILITY: 'runtime.audit-immutability',
  TRANSACTION_ROLLBACK: 'runtime.transaction-rollback',
  POOL_CONTEXT_RESET: 'runtime.pool-context-reset',
  POSTCONDITION_ROLLBACK: 'migration.postcondition-rollback',
  DENY_SET_ROLE_MIGRATOR: 'runtime.deny-set-role-migrator',
  DENY_SET_ROLE_OWNER: 'runtime.deny-set-role-owner',
  DENY_SET_ROLE_TENANT: 'runtime.deny-set-role-tenant',
  DENY_AUTH_READ_TENANT: 'runtime.deny-auth-read-tenant',
  DENY_TENANT_READ_AUTH: 'runtime.deny-tenant-read-auth',
  DENY_CROSS_BUSINESS: 'runtime.deny-cross-business',
  DENY_READ_WRITE: 'runtime.deny-read-write',
  DENY_AUDIT_READ_WRITE: 'runtime.deny-audit-read-write',
  DENY_AUDIT_UPDATE: 'runtime.deny-audit-update',
  DENY_AUDIT_DELETE: 'runtime.deny-audit-delete',
  DENY_AUDIT_TRUNCATE: 'runtime.deny-audit-truncate',
  DENY_AUDIT_TRIGGER_UPDATE: 'runtime.deny-audit-trigger-update',
  DENY_AUDIT_TRIGGER_DELETE: 'runtime.deny-audit-trigger-delete',
  DENY_AUDIT_TRIGGER_TRUNCATE: 'runtime.deny-audit-trigger-truncate',
  VERIFIER_CONFIGURATION: 'verifier.configuration',
  VERIFIER_CONNECTIONS: 'verifier.connection-identity',
  VERIFIER_ROLE_MEMBERSHIPS: 'verifier.role-memberships',
  MIGRATION_LOGIN_PATHS: 'verifier.migration-login-paths',
  VERIFIER_AUTH_CATALOG: 'verifier.auth-catalog',
  VERIFIER_TENANT_CATALOG: 'verifier.tenant-catalog',
})

const allowedPhases = new Set(Object.values(DIAGNOSTIC_PHASE))
const allowedAssertions = new Set(Object.values(DIAGNOSTIC_ASSERTION))
const allowedCommands = new Set(Object.values(DIAGNOSTIC_COMMAND))
const sqlStatePattern = /^[0-9A-Z]{5}$/
const safeProcessCodePattern = /^[A-Z0-9_]{2,24}$/

function isPromise(value) {
  return value !== null && typeof value === 'object' && typeof value.then === 'function'
}

function safeSqlState(error) {
  return typeof error?.code === 'string' && sqlStatePattern.test(error.code) ? error.code : undefined
}

function childStatus(error) {
  if (!error || typeof error !== 'object' || error.name !== 'ChildProcessFailure') return {}
  const status = Number.isInteger(error.exitStatus) && error.exitStatus >= 0 && error.exitStatus <= 255
    ? error.exitStatus
    : undefined
  const signal = typeof error.signal === 'string'
    && Object.hasOwn(osConstants.signals, error.signal)
    ? error.signal
    : undefined
  const spawnCode = typeof error.spawnCode === 'string' && safeProcessCodePattern.test(error.spawnCode)
    ? error.spawnCode
    : undefined
  const command = allowedCommands.has(error.commandId) ? error.commandId : undefined
  return {
    ...(command === undefined ? {} : { command }),
    ...(status === undefined ? {} : { exitCode: status }),
    ...(signal === undefined ? {} : { signal }),
    ...(spawnCode === undefined ? {} : { spawnCode }),
  }
}

export class ChildProcessFailure extends Error {
  constructor({ commandId, exitStatus, signal, spawnCode }) {
    super('Child process failed.')
    this.name = 'ChildProcessFailure'
    this.commandId = commandId
    this.exitStatus = exitStatus
    this.signal = signal
    this.spawnCode = spawnCode
  }
}

export function childProcessExitCode(error) {
  const { exitCode, signal } = childStatus(error)
  if (exitCode !== undefined && exitCode !== 0) return exitCode
  if (signal) return 128 + osConstants.signals[signal]
  return 1
}

export function createDiagnostics({
  stdout = process.stdout,
  summaryPath = process.env.GITHUB_STEP_SUMMARY,
  appendSummary = appendFileSync,
} = {}) {
  let activePhase
  let defaultAssertion
  const assertionByError = new WeakMap()
  const reportedErrors = new WeakSet()

  function emit(event, phase, assertion, extra = {}) {
    if (!['START', 'PASS', 'FAIL'].includes(event)) return
    const safeExtra = {}
    if (allowedCommands.has(extra.command)) safeExtra.command = extra.command
    if (Number.isInteger(extra.exitCode) && extra.exitCode >= 0 && extra.exitCode <= 255) {
      safeExtra.exitCode = extra.exitCode
    }
    if (typeof extra.signal === 'string' && Object.hasOwn(osConstants.signals, extra.signal)) {
      safeExtra.signal = extra.signal
    }
    if (typeof extra.sqlState === 'string' && sqlStatePattern.test(extra.sqlState)) {
      safeExtra.sqlState = extra.sqlState
    }
    if (typeof extra.spawnCode === 'string' && safeProcessCodePattern.test(extra.spawnCode)) {
      safeExtra.spawnCode = extra.spawnCode
    }
    const entry = {
      version: 1,
      event,
      phase,
      ...(assertion ? { assertion } : {}),
      ...safeExtra,
    }
    const line = `[stage42a-diagnostic] ${JSON.stringify(entry)}\n`
    try {
      stdout.write(line)
    } catch {
      // Diagnostics are observational and must not replace the check result.
    }

    if (typeof summaryPath === 'string' && summaryPath.length > 0) {
      const summaryLine = [
        `- **${event}**`,
        `phase \`${phase}\``,
        ...(assertion ? [`assertion \`${assertion}\``] : []),
        ...(safeExtra.command === undefined ? [] : [`command \`${safeExtra.command}\``]),
        ...(safeExtra.exitCode === undefined ? [] : [`exit code \`${safeExtra.exitCode}\``]),
        ...(safeExtra.signal === undefined ? [] : [`signal \`${safeExtra.signal}\``]),
        ...(safeExtra.sqlState === undefined ? [] : [`SQLSTATE \`${safeExtra.sqlState}\``]),
        ...(safeExtra.spawnCode === undefined ? [] : [`spawn code \`${safeExtra.spawnCode}\``]),
      ].join(' · ')
      try {
        appendSummary(summaryPath, `${summaryLine}\n`, 'utf8')
      } catch {
        // A missing/unwritable summary must not affect fail-closed checks.
      }
    }
  }

  function startPhase(phase, assertion = DIAGNOSTIC_ASSERTION.UNCLASSIFIED) {
    if (!allowedPhases.has(phase) || !allowedAssertions.has(assertion)) {
      throw new TypeError('Unknown diagnostic identifier.')
    }
    activePhase = phase
    defaultAssertion = assertion
    emit('START', phase)
  }

  function passPhase(phase = activePhase) {
    if (!allowedPhases.has(phase) || phase !== activePhase) {
      throw new TypeError('Diagnostic phase state is invalid.')
    }
    emit('PASS', phase)
    activePhase = undefined
    defaultAssertion = undefined
  }

  function tag(error, assertion) {
    if (!allowedAssertions.has(assertion)) throw new TypeError('Unknown diagnostic identifier.')
    if (error !== null && (typeof error === 'object' || typeof error === 'function')) {
      assertionByError.set(error, assertion)
    }
    return error
  }

  function withAssertion(assertion, action) {
    if (!allowedAssertions.has(assertion)) throw new TypeError('Unknown diagnostic identifier.')
    let result
    try {
      result = action()
    } catch (error) {
      tag(error, assertion)
      throw error
    }
    if (isPromise(result)) {
      return result.catch((error) => {
        tag(error, assertion)
        throw error
      })
    }
    return result
  }

  function fail(error, fallbackAssertion = defaultAssertion ?? DIAGNOSTIC_ASSERTION.UNCLASSIFIED) {
    if (!allowedAssertions.has(fallbackAssertion)) fallbackAssertion = DIAGNOSTIC_ASSERTION.UNCLASSIFIED
    if (error !== null && (typeof error === 'object' || typeof error === 'function')) {
      if (reportedErrors.has(error)) return
      reportedErrors.add(error)
    }
    const phase = activePhase ?? DIAGNOSTIC_PHASE.HARNESS_CONFIGURATION
    const assertion = (error !== null && (typeof error === 'object' || typeof error === 'function')
      ? assertionByError.get(error)
      : undefined) ?? fallbackAssertion
    const extra = {
      ...childStatus(error),
      ...(safeSqlState(error) ? { sqlState: safeSqlState(error) } : {}),
    }
    emit('FAIL', phase, assertion, extra)
    activePhase = undefined
    defaultAssertion = undefined
  }

  async function runPhase(phase, assertion, action) {
    startPhase(phase, assertion)
    try {
      const result = await action()
      passPhase(phase)
      return result
    } catch (error) {
      fail(error, assertion)
      throw error
    }
  }

  return Object.freeze({
    startPhase,
    passPhase,
    tag,
    withAssertion,
    fail,
    runPhase,
  })
}
