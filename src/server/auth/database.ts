import { createServerOnlyFn } from '@tanstack/react-start'
import { drizzle } from 'drizzle-orm/postgres-js'
import postgres from 'postgres'
import { betterAuthSchema } from './schema'

function createAuthDatabase() {
  const databaseUrl = process.env.BETTER_AUTH_DATABASE_URL
  if (!databaseUrl) {
    throw new Error('BETTER_AUTH_DATABASE_URL is required before using the auth database.')
  }

  const connection = postgres(databaseUrl, {
    max: 5,
    idle_timeout: 20,
    connect_timeout: 10,
    prepare: false,
  })

  return drizzle(connection, { schema: betterAuthSchema })
}

export type AuthDatabase = ReturnType<typeof createAuthDatabase>

let cachedAuthDatabase: AuthDatabase | undefined

/** Dedicated server-only pool; never falls back to the tenant DATABASE_URL. */
export const getAuthDatabase = createServerOnlyFn(() => {
  cachedAuthDatabase ??= createAuthDatabase()
  return cachedAuthDatabase
})
