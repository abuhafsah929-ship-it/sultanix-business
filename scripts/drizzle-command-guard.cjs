'use strict'

const VALUE_OPTIONS = new Set([
  '--config', '--dialect', '--schema', '--out', '--driver', '--url', '--name', '--casing',
])
const MUTATING_OR_NON_GENERATION_COMMANDS = new Set([
  'migrate', 'push', 'up', 'drop', 'studio', 'introspect', 'check', 'export',
])
const KNOWN_COMMANDS = new Set(['generate', ...MUTATING_OR_NON_GENERATION_COMMANDS])
const ERROR_MESSAGE = 'Direct Drizzle Kit commands are disabled; only non-applying `generate` is allowed. Use `npm run db:migrate` for schema changes.'

/** Resolve the first positional command while skipping known option values. */
function getDrizzleCommand(args) {
  for (let index = 0; index < args.length; index += 1) {
    const argument = args[index]
    if (!argument.startsWith('-')) return argument
    if (argument.includes('=')) continue
    if (VALUE_OPTIONS.has(argument)) index += 1
  }
  return undefined
}

/** Deny by default; even a mutating command hidden among arguments is rejected. */
function assertAllowedDrizzleCommand(args) {
  if (args.some((argument) => MUTATING_OR_NON_GENERATION_COMMANDS.has(argument))) {
    throw new Error(ERROR_MESSAGE)
  }

  const command = getDrizzleCommand(args)
  if (command === 'generate') return
  if (command === undefined && (args.includes('--help') || args.includes('-h')
    || args.includes('--version') || args.includes('-v'))) return
  throw new Error(ERROR_MESSAGE)
}

module.exports = { assertAllowedDrizzleCommand, getDrizzleCommand }
