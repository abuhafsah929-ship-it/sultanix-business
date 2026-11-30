import { createServerOnlyFn } from '@tanstack/react-start'
import { betterAuth } from 'better-auth'
import { tanstackStartCookies } from 'better-auth/tanstack-start'
import { drizzleAdapter } from 'better-auth/adapters/drizzle'
import { getAuthDatabase } from './database'
import { betterAuthSchema } from './schema'

export interface BetterAuthEnvironment {
  databaseUrl: string
  secret: string
  baseURL: string
  trustedOrigins: string[]
}

/** Parse and validate required server-only configuration without opening a connection. */
export function parseBetterAuthEnvironment(
  source: Record<string, string | undefined>,
  nodeEnvironment = process.env.NODE_ENV ?? 'development',
): BetterAuthEnvironment {
  const databaseUrl = required(source, 'BETTER_AUTH_DATABASE_URL')
  let database: URL
  try {
    database = new URL(databaseUrl)
  } catch {
    throw new Error('BETTER_AUTH_DATABASE_URL must be a PostgreSQL URL.')
  }
  if (!['postgres:', 'postgresql:'].includes(database.protocol) || !database.hostname) {
    throw new Error('BETTER_AUTH_DATABASE_URL must be a PostgreSQL URL.')
  }
  const tenantDatabaseUrl = source.DATABASE_URL?.trim()
  if (tenantDatabaseUrl) {
    try {
      const tenantDatabase = new URL(tenantDatabaseUrl)
      if (database.hostname === tenantDatabase.hostname && database.port === tenantDatabase.port
        && database.username === tenantDatabase.username) {
        throw new Error('BETTER_AUTH_DATABASE_URL must use a distinct database role from DATABASE_URL.')
      }
    } catch (error) {
      if (error instanceof Error && error.message.startsWith('BETTER_AUTH_DATABASE_URL')) throw error
      // Tenant URL validation is owned by the existing tenant DB configuration.
    }
  }

  const secret = required(source, 'BETTER_AUTH_SECRET')
  if (secret === source.SULTANIX_CONTEXT_SIGNING_KEY) {
    throw new Error('BETTER_AUTH_SECRET must be independent from the tenant context signing key.')
  }
  if (Buffer.byteLength(secret, 'utf8') < 32 || /^(replace|change|your[_ -])/i.test(secret)) {
    throw new Error('BETTER_AUTH_SECRET must be a non-placeholder secret of at least 32 bytes.')
  }

  const baseURL = parseOrigin(required(source, 'BETTER_AUTH_URL'), nodeEnvironment, 'BETTER_AUTH_URL')
  const trustedOrigins = required(source, 'BETTER_AUTH_TRUSTED_ORIGINS')
    .split(',')
    .map((origin) => parseOrigin(origin.trim(), nodeEnvironment, 'BETTER_AUTH_TRUSTED_ORIGINS'))
  if (!trustedOrigins.length || trustedOrigins.some((origin) => origin === '*')) {
    throw new Error('BETTER_AUTH_TRUSTED_ORIGINS must contain explicit origins; wildcards are not allowed.')
  }
  if (new Set(trustedOrigins).size !== trustedOrigins.length) {
    throw new Error('BETTER_AUTH_TRUSTED_ORIGINS must not contain duplicates.')
  }
  if (!trustedOrigins.includes(baseURL)) {
    throw new Error('BETTER_AUTH_URL must also appear in BETTER_AUTH_TRUSTED_ORIGINS.')
  }

  return { databaseUrl, secret, baseURL, trustedOrigins }
}

function required(source: Record<string, string | undefined>, key: string): string {
  const value = source[key]?.trim()
  if (!value) throw new Error(`${key} is required; authentication stays unavailable until it is configured.`)
  return value
}

function parseOrigin(value: string, nodeEnvironment: string, variable: string): string {
  // Better Auth treats '*' and '?' in trustedOrigins as matcher syntax. Reject
  // those characters before URL normalization can hide or reinterpret them.
  if (/[?*]/.test(value)) {
    throw new Error(`${variable} must be an exact origin; wildcard patterns are not allowed.`)
  }
  if (/[\\\u0000-\u0020\u007f]/.test(value)) {
    throw new Error(`${variable} contains unsupported whitespace or URL characters.`)
  }

  // Accept only an authority with an optional root slash. This intentionally
  // excludes path/query/fragment forms and parser-ambiguous backslash syntax.
  const syntax = /^(https?):\/\/([^/?#]+)\/?$/i.exec(value)
  if (!syntax) {
    throw new Error(`${variable} must be an explicit HTTP(S) origin without a path, query, or fragment.`)
  }

  const rawAuthority = syntax[2]
  if (rawAuthority.includes('@')) {
    throw new Error(`${variable} must not contain URL credentials.`)
  }

  let url: URL
  try {
    url = new URL(value)
  } catch {
    throw new Error(`${variable} must contain a well-formed HTTP(S) origin.`)
  }
  if (!['http:', 'https:'].includes(url.protocol) || !url.hostname || url.origin === 'null') {
    throw new Error(`${variable} must be a supported HTTP(S) origin.`)
  }

  // Reject URL parser aliases such as integer/octal IPv4 spellings and trailing
  // DNS dots. Case and explicit default ports remain valid canonical origins.
  const rawHost = rawAuthority.startsWith('[')
    ? rawAuthority.slice(0, rawAuthority.indexOf(']') + 1)
    : rawAuthority.split(':', 1)[0]
  if (rawHost.toLowerCase() !== url.hostname.toLowerCase() || rawHost.endsWith('.')
    || rawHost.includes('_') || rawAuthority.endsWith(':')) {
    throw new Error(`${variable} must use an unambiguous canonical hostname.`)
  }

  const localHttp = ['development', 'test'].includes(nodeEnvironment)
    && url.protocol === 'http:'
    && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)
  if (!localHttp && url.protocol !== 'https:') {
    throw new Error(`${variable} must be an HTTPS origin (HTTP is allowed only for local development).`)
  }
  return url.origin
}

function createBetterAuthInstance() {
  const environment = parseBetterAuthEnvironment(process.env)
  return betterAuth({
    database: drizzleAdapter(getAuthDatabase(), {
      provider: 'pg',
      schema: betterAuthSchema,
    }),
    baseURL: environment.baseURL,
    secret: environment.secret,
    trustedOrigins: environment.trustedOrigins,
    emailAndPassword: { enabled: false },
    session: { storeSessionInDatabase: true },
    rateLimit: { enabled: true, storage: 'database' },
    plugins: [tanstackStartCookies()],
  })
}

let authInstance: ReturnType<typeof createBetterAuthInstance> | undefined

/** Server-only singleton; no handler is mounted in this foundation stage. */
export const getBetterAuth = createServerOnlyFn(() => {
  authInstance ??= createBetterAuthInstance()
  return authInstance
})
