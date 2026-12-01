import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import {
  ChildProcessFailure,
  childProcessExitCode,
  createDiagnostics,
  DIAGNOSTIC_ASSERTION,
  DIAGNOSTIC_PHASE,
} from './stage-4-2a-diagnostics.mjs'

function memoryOutput() {
  const chunks = []
  return {
    chunks,
    write(chunk) {
      chunks.push(String(chunk))
      return true
    },
    text() {
      return chunks.join('')
    },
  }
}

describe('Stage 4.2A structured diagnostics', () => {
  it('records ordered phase start/pass events in stdout and the GitHub step summary', async () => {
    const directory = mkdtempSync(join(tmpdir(), 'stage42a-diagnostics-'))
    const summaryPath = join(directory, 'summary.md')
    const stdout = memoryOutput()
    const diagnostics = createDiagnostics({ stdout, summaryPath })

    try {
      await diagnostics.runPhase(
        DIAGNOSTIC_PHASE.MIGRATIONS,
        DIAGNOSTIC_ASSERTION.MIGRATION_COMMAND,
        async () => 'completed',
      )
      const entries = stdout.text().trim().split('\n').map((line) => JSON.parse(line.replace(/^\[stage42a-diagnostic\] /, '')))
      expect(entries).toEqual([
        { version: 1, event: 'START', phase: DIAGNOSTIC_PHASE.MIGRATIONS },
        { version: 1, event: 'PASS', phase: DIAGNOSTIC_PHASE.MIGRATIONS },
      ])
      expect(readFileSync(summaryPath, 'utf8')).toContain('phase `migration.apply`')
      expect(readFileSync(summaryPath, 'utf8')).toContain('**PASS**')
    } finally {
      rmSync(directory, { recursive: true, force: true })
    }
  })

  it('reports only allowlisted failure metadata and never serializes exception text', async () => {
    const directory = mkdtempSync(join(tmpdir(), 'stage42a-diagnostics-'))
    const summaryPath = join(directory, 'summary.md')
    const stdout = memoryOutput()
    const diagnostics = createDiagnostics({ stdout, summaryPath })
    const secret = 'password=do-not-print; postgresql://user:secret@host/db; signing-key-xyz'
    const failure = Object.assign(new Error(secret), { code: '23505' })

    try {
      await expect(diagnostics.runPhase(
        DIAGNOSTIC_PHASE.RUNTIME_CATALOG,
        DIAGNOSTIC_ASSERTION.MIGRATION_LOGIN_PATHS,
        async () => diagnostics.withAssertion(DIAGNOSTIC_ASSERTION.MIGRATION_LOGIN_PATHS, () => { throw failure }),
      )).rejects.toBe(failure)

      const output = `${stdout.text()}\n${readFileSync(summaryPath, 'utf8')}`
      expect(output).not.toContain(secret)
      expect(output).not.toContain('do-not-print')
      expect(output).not.toContain('postgresql://')
      expect(output).not.toContain('signing-key-xyz')
      expect(output).toContain('"event":"FAIL"')
      expect(output).toContain('"assertion":"verifier.migration-login-paths"')
      expect(output).toContain('"sqlState":"23505"')
      const failureEntry = stdout.text().trim().split('\n')
        .map((line) => JSON.parse(line.replace(/^\[stage42a-diagnostic\] /, '')))
        .find((entry) => entry.event === 'FAIL')
      expect(Object.keys(failureEntry).sort()).toEqual(['assertion', 'event', 'phase', 'sqlState', 'version'])
      expect(output).not.toContain('detail')
      expect(output).not.toContain('stack')
    } finally {
      rmSync(directory, { recursive: true, force: true })
    }
  })

  it('preserves child exit status and reports signal without exposing child output', async () => {
    const stdout = memoryOutput()
    const diagnostics = createDiagnostics({ stdout, summaryPath: undefined })
    const childFailure = new ChildProcessFailure({
      commandId: 'db-migrate',
      exitStatus: 23,
      signal: undefined,
      spawnCode: undefined,
    })

    expect(childProcessExitCode(childFailure)).toBe(23)
    diagnostics.startPhase(DIAGNOSTIC_PHASE.MIGRATIONS, DIAGNOSTIC_ASSERTION.MIGRATION_COMMAND)
    diagnostics.fail(childFailure)
    expect(stdout.text()).toContain('"exitCode":23')
    expect(stdout.text()).toContain('"command":"db-migrate"')
    expect(stdout.text()).not.toContain('npm run')

    const signaled = new ChildProcessFailure({
      commandId: 'runtime-role-verifier',
      exitStatus: null,
      signal: 'SIGTERM',
      spawnCode: undefined,
    })
    expect(childProcessExitCode(signaled)).toBe(128 + 15)
    const signalOutput = memoryOutput()
    const signalDiagnostics = createDiagnostics({ stdout: signalOutput, summaryPath: undefined })
    signalDiagnostics.startPhase(DIAGNOSTIC_PHASE.RUNTIME_CATALOG, DIAGNOSTIC_ASSERTION.RUNTIME_CATALOG)
    signalDiagnostics.fail(signaled)
    expect(signalOutput.text()).toContain('"signal":"SIGTERM"')
  })

  it('does not advance to a later phase after a phase rejects', async () => {
    const stdout = memoryOutput()
    const diagnostics = createDiagnostics({ stdout, summaryPath: undefined })
    let laterPhaseStarted = false
    const run = async () => {
      await diagnostics.runPhase(
        DIAGNOSTIC_PHASE.MIGRATIONS,
        DIAGNOSTIC_ASSERTION.MIGRATION_COMMAND,
        async () => { throw new Error('sensitive synthetic failure') },
      )
      laterPhaseStarted = true
      await diagnostics.runPhase(
        DIAGNOSTIC_PHASE.RUNTIME_CATALOG,
        DIAGNOSTIC_ASSERTION.RUNTIME_CATALOG,
        async () => undefined,
      )
    }

    await expect(run()).rejects.toThrow('sensitive synthetic failure')
    expect(laterPhaseStarted).toBe(false)
    expect(stdout.text()).not.toContain('sensitive synthetic failure')
    expect(stdout.text()).not.toContain('runtime.catalog-audit')
    expect(stdout.text()).toContain('"assertion":"migration.command"')
  })

  it('sets a nonzero process exit code when a security failure coincides with summary write failures', () => {
    const diagnosticsModuleUrl = new URL('./stage-4-2a-diagnostics.mjs', import.meta.url).href
    const secret = 'password=security-failure-secret; postgresql://user:secret@host/db; SELECT sensitive_column FROM auth.users; signing-key-xyz'
    const childScript = `
      import {
        childProcessExitCode,
        createDiagnostics,
        DIAGNOSTIC_ASSERTION,
        DIAGNOSTIC_PHASE,
      } from ${JSON.stringify(diagnosticsModuleUrl)}

      let summaryWriteAttempts = 0
      let summaryWriteThrows = 0
      const diagnostics = createDiagnostics({
        summaryPath: 'simulated-GITHUB_STEP_SUMMARY.md',
        appendSummary() {
          summaryWriteAttempts += 1
          try {
            throw new Error('summary-write-secret')
          } catch (error) {
            summaryWriteThrows += 1
            throw error
          }
        },
      })
      const securityFailure = new Error(${JSON.stringify(secret)})

      async function main() {
        await diagnostics.runPhase(
          DIAGNOSTIC_PHASE.PERMISSION_BOUNDARIES,
          DIAGNOSTIC_ASSERTION.DENY_CROSS_BUSINESS,
          async () => { throw securityFailure },
        )
        process.stdout.write('LATER_PHASE_EXECUTED\\n')
        await diagnostics.runPhase(
          DIAGNOSTIC_PHASE.AUDIT_IMMUTABILITY,
          DIAGNOSTIC_ASSERTION.AUDIT_IMMUTABILITY,
          async () => undefined,
        )
      }

      main().catch((error) => {
        if (summaryWriteAttempts !== 2 || summaryWriteThrows !== 2) {
          process.stderr.write('Summary writer was not invoked and failed for both diagnostics.\\n')
          process.exitCode = 91
          return
        }
        if (error !== securityFailure) {
          process.stderr.write('Original security failure was not preserved.\\n')
          process.exitCode = 90
          return
        }
        process.stdout.write('SUMMARY_WRITER_INVOKED_AND_THROWN_TWICE\\n')
        diagnostics.fail(error, DIAGNOSTIC_ASSERTION.UNCLASSIFIED)
        process.exitCode = childProcessExitCode(error)
      })
    `
    const result = spawnSync(process.execPath, ['--input-type=module', '-e', childScript], {
      encoding: 'utf8',
      timeout: 10_000,
    })

    expect(result.error).toBeUndefined()
    expect(result.signal).toBeNull()
    expect(result.status).toBeGreaterThan(0)
    expect(result.status).toBe(1)
    const output = `${result.stdout}\n${result.stderr}`
    expect(output).toContain('SUMMARY_WRITER_INVOKED_AND_THROWN_TWICE')
    expect(output).toContain('"event":"FAIL"')
    expect(output).toContain('"assertion":"runtime.deny-cross-business"')
    expect(output).not.toContain('"event":"PASS"')
    expect(output).not.toContain('runtime.audit-immutability')
    expect(output).not.toContain('LATER_PHASE_EXECUTED')
    expect(output).not.toContain('Original security failure was not preserved')
    expect(output).not.toContain('Error:')
    expect(output).not.toContain('security-failure-secret')
    expect(output).not.toContain('postgresql://')
    expect(output).not.toContain('SELECT sensitive_column')
    expect(output).not.toContain('password=')
    expect(output).not.toContain('signing-key-xyz')
    expect(output).not.toContain('summary-write-secret')
  })
})
