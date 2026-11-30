import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import {
  assertDrizzleGuardModule,
  assertNpmPackageManager,
  assertPatchedDrizzleCli,
  assertSupportedNpmDrizzleLayout,
  DRIZZLE_KIT_PATCH_LINE,
  EXPECTED_DRIZZLE_KIT_VERSION,
} from './drizzle-cli-contract.mjs'
import { verifyDrizzleKitCli } from './verify-drizzle-kit-cli.mjs'

const manifest = JSON.parse(readFileSync(resolve(process.cwd(), 'package.json'), 'utf8'))
const runner = readFileSync(resolve(process.cwd(), 'scripts/db-migrate.mjs'), 'utf8')
const supportedInstall = {
  version: EXPECTED_DRIZZLE_KIT_VERSION,
  binTarget: 'bin.cjs',
  packageDirectory: '/project/node_modules/drizzle-kit',
  expectedPackageDirectory: '/project/node_modules/drizzle-kit',
  packageIsSymlink: false,
  userAgent: 'npm/10.9.0 node/v22.0.0',
}
const patchedCli = `#!/usr/bin/env node\n${DRIZZLE_KIT_PATCH_LINE}\n"use strict";\n`

describe('Drizzle CLI install and workflow contract', () => {
  it('accepts only npm and the exact pinned package layout/executable mapping', () => {
    expect(() => assertNpmPackageManager('npm/10.9.0 node/v22.0.0')).not.toThrow()
    expect(() => assertNpmPackageManager('pnpm/9.0.0 node/v22.0.0')).toThrow(/Only npm is supported/)
    expect(() => assertNpmPackageManager('yarn/4.0.0 node/v22.0.0')).toThrow(/Only npm is supported/)
    expect(() => assertSupportedNpmDrizzleLayout(supportedInstall)).not.toThrow()
    expect(() => assertSupportedNpmDrizzleLayout({ ...supportedInstall, version: '0.31.12' }))
      .toThrow(/not reviewed/)
    expect(() => assertSupportedNpmDrizzleLayout({ ...supportedInstall, binTarget: 'other.cjs' }))
      .toThrow(/mapping changed/)
    expect(() => assertSupportedNpmDrizzleLayout({ ...supportedInstall, packageIsSymlink: true }))
      .toThrow(/Unsupported Drizzle Kit install layout/)
    expect(() => assertSupportedNpmDrizzleLayout({ ...supportedInstall, packageDirectory: '/project/node_modules/.pnpm/drizzle-kit' }))
      .toThrow(/Unsupported Drizzle Kit install layout/)
  })

  it('verifies the actual installed CLI without opening a database connection', async () => {
    await expect(verifyDrizzleKitCli()).resolves.toBe(true)
  })

  it('models enabled and disabled install lifecycle scripts: missing patch/module fails closed', () => {
    const guardSource = readFileSync(resolve(process.cwd(), 'scripts/drizzle-command-guard.cjs'), 'utf8')
    expect(() => assertDrizzleGuardModule(guardSource)).not.toThrow()
    expect(() => assertDrizzleGuardModule('module.exports = {};')).toThrow(/missing or malformed/)
    expect(() => assertPatchedDrizzleCli(patchedCli)).not.toThrow()
    expect(() => assertPatchedDrizzleCli('#!/usr/bin/env node\n"use strict";'))
      .toThrow(/guard is missing/)
  })

  it('requires the documented migration script and runner to verify the patch before a DB connection', () => {
    expect(manifest.scripts.postinstall).toBe('node scripts/patch-drizzle-kit-cli.mjs')
    expect(manifest.scripts['db:verify-cli']).toBe('node scripts/verify-drizzle-kit-cli.mjs')
    expect(manifest.scripts['db:migrate']).toContain('npm run db:verify-cli')
    expect(runner.indexOf('await verifyDrizzleKitCli()')).toBeGreaterThanOrEqual(0)
    expect(runner.indexOf('await verifyDrizzleKitCli()')).toBeLessThan(runner.indexOf('const databaseUrl'))
  })
})
