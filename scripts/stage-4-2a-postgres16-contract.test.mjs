import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'

const workflow = readFileSync(new URL('../.github/workflows/stage-4-2a-postgres16.yml', import.meta.url), 'utf8')
const harness = readFileSync(new URL('./stage-4-2a-postgres16.mjs', import.meta.url), 'utf8')
const verifier = readFileSync(new URL('./verify-auth-runtime-role.mjs', import.meta.url), 'utf8')
const diagnostics = readFileSync(new URL('./stage-4-2a-diagnostics.mjs', import.meta.url), 'utf8')

function hasNarrowPushTrigger(source) {
  const lines = source.split(/\r?\n/)
  const onStart = lines.findIndex((line) => line === 'on:')
  if (onStart < 0) return false
  let onEnd = onStart + 1
  while (onEnd < lines.length && (lines[onEnd] === '' || /^\s/.test(lines[onEnd]))) onEnd += 1
  const onLines = lines.slice(onStart + 1, onEnd)
  const events = onLines
    .filter((line) => /^  [A-Za-z_][A-Za-z0-9_-]*:\s*$/.test(line))
    .map((line) => line.trim().replace(/:$/, ''))
    .sort()
  if (JSON.stringify(events) !== JSON.stringify(['push', 'workflow_dispatch'])) return false

  const pushStart = onLines.findIndex((line) => line === '  push:')
  if (pushStart < 0) return false
  const pushEnd = onLines.findIndex((line, index) => index > pushStart && /^  [A-Za-z_][A-Za-z0-9_-]*:\s*$/.test(line))
  const pushLines = onLines.slice(pushStart, pushEnd < 0 ? undefined : pushEnd)
  while (pushLines.at(-1) === '') pushLines.pop()
  return JSON.stringify(pushLines) === JSON.stringify([
    '  push:',
    '    branches:',
    "      - 'arena/747453d9-sultanix-business'",
    '    paths:',
    "      - '.github/workflows/stage-4-2a-postgres16.yml'",
  ])
}

describe('Stage 4.2A disposable PostgreSQL workflow contract', () => {
  it('accepts manual dispatch plus only the exact feature-branch/workflow-file push trigger', () => {
    expect(hasNarrowPushTrigger(workflow)).toBe(true)
  })

  it.each([
    ['another branch', workflow.replace("      - 'arena/747453d9-sultanix-business'", "      - 'arena/747453d9-sultanix-business'\n      - 'main'")],
    ['a wildcard branch', workflow.replace("      - 'arena/747453d9-sultanix-business'", "      - '**'")],
    ['another path', workflow.replace("      - '.github/workflows/stage-4-2a-postgres16.yml'", "      - '.github/workflows/stage-4-2a-postgres16.yml'\n      - '**'")],
    ['a wildcard path', workflow.replace("      - '.github/workflows/stage-4-2a-postgres16.yml'", "      - '.github/workflows/**'")],
    ['an additional push filter', workflow.replace('    paths:\n', '    paths:\n').replace("      - '.github/workflows/stage-4-2a-postgres16.yml'", "      - '.github/workflows/stage-4-2a-postgres16.yml'\n    tags:\n      - 'v*'")],
    ['an extra automatic event', workflow.replace('  push:\n', '  pull_request:\n  push:\n')],
  ])('rejects broader trigger configuration (%s)', (_label, changedWorkflow) => {
    expect(hasNarrowPushTrigger(changedWorkflow)).toBe(false)
  })

  it('keeps permissions read-only and pins every GitHub Action to a full commit SHA', () => {
    expect(workflow).toMatch(/^permissions:\n  contents: read\n/m)
    expect(workflow).not.toMatch(/secrets\./i)
    const uses = [...workflow.matchAll(/^\s+uses:\s+([^\s]+)\s*$/gm)].map((match) => match[1])
    expect(uses.length).toBeGreaterThan(0)
    expect(uses.every((action) => /@[0-9a-f]{40}$/.test(action))).toBe(true)
  })

  it('uses the official PostgreSQL 16 service without publishing a database port', () => {
    expect(workflow).toMatch(/^\s+image: postgres:16\s*$/m)
    expect(workflow).toMatch(/POSTGRES_HOST_AUTH_METHOD:\s*scram-sha-256/)
    expect(workflow).toMatch(/POSTGRES_PASSWORD:\s*\$\{\{\s*format\(/)
    expect(workflow).not.toMatch(/^\s+ports:/m)
    expect(workflow).toMatch(/POSTGRES_HOST_AUTH_METHOD/)
  })

  it('keeps diagnostics phase-specific, secret-safe, and fail-closed', () => {
    expect(harness).toMatch(/DIAGNOSTIC_PHASE\.MIGRATIONS/)
    expect(harness).toMatch(/DIAGNOSTIC_PHASE\.RUNTIME_CATALOG/)
    expect(harness).toMatch(/stdio:\s*'ignore'/)
    expect(harness).not.toMatch(/stdio:\s*'inherit'/)
    expect(harness).not.toMatch(/::add-mask::/)
    expect(harness).toMatch(/process\.exitCode\s*=\s*childProcessExitCode\(error\)/)
    expect(verifier).toMatch(/assertMigrationLoginMembershipPaths\(/)
    expect(verifier).toMatch(/withAssertion\(DIAGNOSTIC_ASSERTION\.MIGRATION_LOGIN_PATHS/)
    expect(verifier).toMatch(/process\.exitCode\s*=\s*1/)
    expect(verifier).toMatch(/diagnostics\.fail\(error/)
    expect(diagnostics).toMatch(/GITHUB_STEP_SUMMARY/)
    expect(diagnostics).toMatch(/allowedPhases/)
    expect(diagnostics).toMatch(/allowedAssertions/)
    expect(diagnostics).not.toMatch(/error\.message|error\.stack/)
  })

  it('generates role credentials and the signing key in memory, then runs the guarded migration and live catalog audit', () => {
    expect(harness).toMatch(/randomBytes\(32\)/)
    expect(harness).toMatch(/createHmac\('sha256'/)
    expect(harness).toMatch(/npm',\s*\['run',\s*'db:migrate'\]/)
    expect(harness).toMatch(/verify-auth-runtime-role\.mjs/)
    expect(harness).toMatch(/server\.version_num >= 160000 && server\.version_num < 170000/)
    expect(harness).not.toMatch(/writeFile|appendFile|createWriteStream/)
  })
})
