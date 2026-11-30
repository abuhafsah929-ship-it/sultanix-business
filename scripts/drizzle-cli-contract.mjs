import { resolve } from 'node:path'

export const EXPECTED_DRIZZLE_KIT_VERSION = '0.31.11'
export const DRIZZLE_KIT_PATCH_LINE = 'require("../../scripts/drizzle-command-guard.cjs").assertAllowedDrizzleCommand(process.argv.slice(2));'

export function assertNpmPackageManager(userAgent) {
  if (typeof userAgent !== 'string' || !/^npm\//i.test(userAgent)) {
    throw new Error('Only npm is supported for installing or verifying Drizzle Kit; use the committed package-lock.json.')
  }
}

export function assertSupportedNpmDrizzleLayout({
  version,
  binTarget,
  packageDirectory,
  expectedPackageDirectory,
  packageIsSymlink,
  userAgent,
}) {
  assertNpmPackageManager(userAgent)
  if (version !== EXPECTED_DRIZZLE_KIT_VERSION) {
    throw new Error(`Drizzle Kit ${version} is not reviewed; expected ${EXPECTED_DRIZZLE_KIT_VERSION}.`)
  }
  if (binTarget !== 'bin.cjs') {
    throw new Error('Drizzle Kit executable mapping changed; review the CLI guard before upgrading.')
  }
  if (packageIsSymlink || resolve(packageDirectory) !== resolve(expectedPackageDirectory)) {
    throw new Error('Unsupported Drizzle Kit install layout. Use npm with the repository lockfile; pnpm, Yarn PnP, and symlinked package layouts are not validated.')
  }
}

export function assertDrizzleGuardModule(source) {
  if (!source.includes('function assertAllowedDrizzleCommand')
    || !source.includes('module.exports = { assertAllowedDrizzleCommand, getDrizzleCommand }')
    || !source.includes('Direct Drizzle Kit commands are disabled')) {
    throw new Error('Drizzle command-guard module is missing or malformed; refusing database migration.')
  }
}

export function assertPatchedDrizzleCli(source) {
  const shebang = '#!/usr/bin/env node\n'
  if (!source.startsWith(shebang)) {
    throw new Error('Drizzle Kit CLI entrypoint changed; refusing to trust an unverified command guard.')
  }
  if (!source.slice(shebang.length).startsWith(`${DRIZZLE_KIT_PATCH_LINE}\n`)) {
    throw new Error('Drizzle Kit CLI guard is missing. Run npm install with lifecycle scripts enabled before database migration.')
  }
}
