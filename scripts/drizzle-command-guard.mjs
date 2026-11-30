import guard from './drizzle-command-guard.cjs'

export const { assertAllowedDrizzleCommand, getDrizzleCommand } = guard

// Defense in depth for the default project config. The installed CLI is also
// guarded directly, so an alternative --config cannot bypass enforcement.
const entrypoint = process.argv[1]?.replaceAll('\\', '/') ?? ''
if (entrypoint.endsWith('/drizzle-kit/bin.cjs') || entrypoint.endsWith('/.bin/drizzle-kit')) {
  assertAllowedDrizzleCommand(process.argv.slice(2))
}
