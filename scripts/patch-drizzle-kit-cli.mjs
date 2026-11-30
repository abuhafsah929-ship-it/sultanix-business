import { createRequire } from 'node:module'
import { lstat, readFile, realpath, writeFile } from 'node:fs/promises'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  assertDrizzleGuardModule,
  assertPatchedDrizzleCli,
  assertSupportedNpmDrizzleLayout,
  DRIZZLE_KIT_PATCH_LINE,
} from './drizzle-cli-contract.mjs'

const require = createRequire(import.meta.url)
const root = dirname(dirname(fileURLToPath(import.meta.url)))
const expectedPackageDirectory = resolve(root, 'node_modules', 'drizzle-kit')
const injection = `\n${DRIZZLE_KIT_PATCH_LINE}\n`

let packageEntry
try {
  packageEntry = require.resolve('drizzle-kit')
} catch (error) {
  if (error?.code === 'MODULE_NOT_FOUND') {
    // Production-only installs omit this dev dependency and therefore have no
    // local Drizzle Kit executable to patch.
    console.info('Drizzle Kit is not installed; CLI guard patch skipped.')
  } else {
    throw error
  }
}

if (packageEntry) {
  const packageDirectory = dirname(packageEntry)
  const packageJsonPath = join(packageDirectory, 'package.json')
  const metadata = JSON.parse(await readFile(packageJsonPath, 'utf8'))
  const declaredBin = typeof metadata.bin === 'string' ? metadata.bin : metadata.bin?.['drizzle-kit']
  const binTarget = typeof declaredBin === 'string' ? declaredBin.replace(/^\.\//, '') : declaredBin
  const packageLink = await lstat(expectedPackageDirectory)
  assertSupportedNpmDrizzleLayout({
    version: metadata.version,
    binTarget,
    packageDirectory: await realpath(packageDirectory),
    expectedPackageDirectory: await realpath(expectedPackageDirectory),
    packageIsSymlink: packageLink.isSymbolicLink(),
    userAgent: process.env.npm_config_user_agent,
  })
  assertDrizzleGuardModule(await readFile(join(root, 'scripts', 'drizzle-command-guard.cjs'), 'utf8'))

  const cliPath = join(packageDirectory, binTarget)
  let cli = await readFile(cliPath, 'utf8')
  if (!cli.startsWith('#!/usr/bin/env node\n')) {
    throw new Error('Drizzle Kit CLI entrypoint changed; refusing to install an unverified command guard.')
  }
  if (!cli.slice('#!/usr/bin/env node\n'.length).startsWith(`${DRIZZLE_KIT_PATCH_LINE}\n`)) {
    cli = cli.replace('#!/usr/bin/env node\n', `#!/usr/bin/env node${injection}`)
    await writeFile(cliPath, cli)
  }

  assertPatchedDrizzleCli(cli)
  console.info(`Installed Drizzle Kit ${metadata.version} CLI command guard using the supported npm layout.`)
}
