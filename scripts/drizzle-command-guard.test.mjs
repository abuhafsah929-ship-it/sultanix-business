import { readFileSync } from 'node:fs'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { assertAllowedDrizzleCommand, getDrizzleCommand } from './drizzle-command-guard.mjs'

const root = fileURLToPath(new URL('../', import.meta.url))
const drizzleCli = fileURLToPath(new URL('../node_modules/drizzle-kit/bin.cjs', import.meta.url))
const executable = fileURLToPath(new URL('../node_modules/.bin/drizzle-kit', import.meta.url))
const installedCliSource = readFileSync(drizzleCli, 'utf8')
const directCommands = ['migrate', 'push', 'up', 'drop', 'studio', 'introspect', 'check', 'export']
const alternativeConfig = '/tmp/sultanix-untrusted-drizzle-config.ts'
const syntheticDatabaseUrl = 'postgresql://synthetic:NOT_A_CREDENTIAL@127.0.0.1:1/synthetic'

const invocationForms = [
  (command) => [command, '--config', alternativeConfig],
  (command) => ['--config', alternativeConfig, command],
  (command) => [`--config=${alternativeConfig}`, '--url', syntheticDatabaseUrl, command],
  (command) => ['--url', syntheticDatabaseUrl, command, `--config=${alternativeConfig}`],
]

describe('installed Drizzle Kit command guard', () => {
  it('patches the installed executable itself instead of relying on the default config import', () => {
    expect(installedCliSource).toContain('scripts/drizzle-command-guard.cjs')
    expect(installedCliSource).toContain('assertAllowedDrizzleCommand(process.argv.slice(2))')
  })

  it('recognizes commands despite config and URL options appearing before or after them', () => {
    expect(getDrizzleCommand(['--config', alternativeConfig, 'push'])).toBe('push')
    expect(getDrizzleCommand(['--config=other.ts', '--url', syntheticDatabaseUrl, 'migrate'])).toBe('migrate')
    expect(getDrizzleCommand(['push', '--config', alternativeConfig])).toBe('push')
  })

  it('allows only static SQL generation and rejects known, unknown, and hidden command tokens', () => {
    expect(() => assertAllowedDrizzleCommand(['generate'])).not.toThrow()
    expect(() => assertAllowedDrizzleCommand(['--config', alternativeConfig, 'generate'])).not.toThrow()
    expect(() => assertAllowedDrizzleCommand(['--config', 'push', 'generate'])).toThrow(/Direct Drizzle Kit commands are disabled/)
    for (const command of directCommands) {
      expect(() => assertAllowedDrizzleCommand([command])).toThrow(/Direct Drizzle Kit commands are disabled/)
    }
    expect(() => assertAllowedDrizzleCommand(['future-ddl-command'])).toThrow(/Direct Drizzle Kit commands are disabled/)
    expect(() => assertAllowedDrizzleCommand(['-h', 'push'])).toThrow(/Direct Drizzle Kit commands are disabled/)
  })

  it('blocks every installed mutating command before config loading, connection, or DDL', () => {
    for (const command of directCommands) {
      for (const makeArgs of invocationForms) {
        for (const [entrypoint, prefix] of [['node bin.cjs', [process.execPath, drizzleCli]], ['.bin executable', [executable]]]) {
          const result = spawnSync(prefix[0], [...prefix.slice(1), ...makeArgs(command)], {
            cwd: root,
            encoding: 'utf8',
            timeout: 15_000,
            env: {
              ...process.env,
              MIGRATION_DATABASE_URL: syntheticDatabaseUrl,
              DATABASE_URL: syntheticDatabaseUrl,
              BETTER_AUTH_DATABASE_URL: syntheticDatabaseUrl,
            },
          })
          const output = `${result.stdout}\n${result.stderr}`
          expect(result.status, `${entrypoint}: ${command} exit status`).not.toBe(0)
          expect(output, `${entrypoint}: ${command} guard message`).toMatch(/Direct Drizzle Kit commands are disabled/)
          expect(output, `${entrypoint}: ${command} must fail before config or DB access`).not.toMatch(
            /Cannot find module|ENOENT|ECONNREFUSED|connect_timeout|password authentication failed|CREATE TABLE|ALTER TABLE/i,
          )
        }
      }
    }
  }, 30_000)

  it('does not allow CLI aliases or arbitrary positional commands as a route to schema changes', () => {
    // Drizzle Kit 0.31.11 advertises no command aliases. Any unrecognized
    // positional token is denied by default; help/version remain read-only.
    expect(() => assertAllowedDrizzleCommand(['--help'])).not.toThrow()
    expect(() => assertAllowedDrizzleCommand(['--version'])).not.toThrow()
    for (const aliasOrUnknown of ['db-push', 'migrate:run', 'apply']) {
      expect(() => assertAllowedDrizzleCommand([aliasOrUnknown])).toThrow(/Direct Drizzle Kit commands are disabled/)
    }
  })
})
