import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'

const workflow = readFileSync(new URL('../.github/workflows/stage-4-2a-postgres16.yml', import.meta.url), 'utf8')
const harness = readFileSync(new URL('./stage-4-2a-postgres16.mjs', import.meta.url), 'utf8')

describe('Stage 4.2A disposable PostgreSQL workflow contract', () => {
  it('is manual-only, read-only, and pins every GitHub Action to a full commit SHA', () => {
    expect(workflow).toMatch(/^on:\n  workflow_dispatch:\n/m)
    expect(workflow).not.toMatch(/^  (push|pull_request|schedule):/m)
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

  it('generates role credentials and the signing key in memory, then runs the guarded migration and live catalog audit', () => {
    expect(harness).toMatch(/randomBytes\(32\)/)
    expect(harness).toMatch(/createHmac\('sha256'/)
    expect(harness).toMatch(/npm',\s*\['run',\s*'db:migrate'\]/)
    expect(harness).toMatch(/verify-auth-runtime-role\.mjs/)
    expect(harness).toMatch(/server\.version_num >= 160000 && server\.version_num < 170000/)
    expect(harness).not.toMatch(/writeFile|appendFile|createWriteStream/)
  })
})
