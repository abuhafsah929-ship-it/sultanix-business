import { createRequire } from 'node:module'
import { lstat, readFile, realpath } from 'node:fs/promises'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  assertDrizzleGuardModule,
  assertPatchedDrizzleCli,
  assertSupportedNpmDrizzleLayout,
} from './drizzle-cli-contract.mjs'

const require = createRequire(import.meta.url)
const root = dirname(dirname(fileURLToPath(import.meta.url)))
const expectedPackageDirectory = resolve(root, 'node_modules', 'drizzle-kit')

/** Fail closed before migration unless the installed CLI patch is verified. */
export async function verifyDrizzleKitCli() {
  let packageEntry
  try {
    packageEntry = require.resolve('drizzle-kit')
  } catch (error) {
    if (error?.code !== 'MODULE_NOT_FOUND') throw error
    const localExecutable = join(root, 'node_modules', '.bin', 'drizzle-kit')
    try {
      await lstat(localExecutable)
    } catch (missingExecutable) {
      if (missingExecutable?.code === 'ENOENT') {
        console.info('Drizzle Kit is absent; no local CLI is available to bypass the migration runner.')
        return false
      }
      throw missingExecutable
    }
    throw new Error('A Drizzle Kit executable exists but its package cannot be verified; refusing database migration.')
  }

  const packageDirectory = dirname(packageEntry)
  const metadata = JSON.parse(await readFile(join(packageDirectory, 'package.json'), 'utf8'))
  const declaredBin = typeof metadata.bin === 'string' ? metadata.bin : metadata.bin?.['drizzle-kit']
  const binTarget = typeof declaredBin === 'string' ? declaredBin.replace(/^\.\//, '') : declaredBin
  const expectedLink = await lstat(expectedPackageDirectory)
  assertSupportedNpmDrizzleLayout({
    version: metadata.version,
    binTarget,
    packageDirectory: await realpath(packageDirectory),
    expectedPackageDirectory: await realpath(expectedPackageDirectory),
    packageIsSymlink: expectedLink.isSymbolicLink(),
    userAgent: process.env.npm_config_user_agent,
  })

  const packageManifest = JSON.parse(await readFile(join(root, 'package.json'), 'utf8'))
  const lockfile = JSON.parse(await readFile(join(root, 'package-lock.json'), 'utf8'))
  if (packageManifest.devDependencies?.['drizzle-kit'] !== metadata.version
    || lockfile.packages?.['']?.devDependencies?.['drizzle-kit'] !== metadata.version
    || lockfile.packages?.['node_modules/drizzle-kit']?.version !== metadata.version) {
    throw new Error('Drizzle Kit manifest, npm lockfile, and installed version do not exactly match; refusing database migration.')
  }

  const cliPath = join(packageDirectory, binTarget)
  const cliSource = await readFile(cliPath, 'utf8')
  assertPatchedDrizzleCli(cliSource)
  const guardSource = await readFile(join(root, 'scripts', 'drizzle-command-guard.cjs'), 'utf8')
  assertDrizzleGuardModule(guardSource)
  console.info(`PASS: Drizzle Kit ${metadata.version} uses the reviewed npm layout and its installed CLI guard is present.`)
  return true
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await verifyDrizzleKitCli()
}
