import { createServerOnlyFn } from '@tanstack/react-start'
import { drizzle } from 'drizzle-orm/postgres-js'
import postgres from 'postgres'
import * as schema from './schema'

export type ServerDatabase = ReturnType<typeof createDatabase>

function createDatabase() {
  const databaseUrl = process.env.DATABASE_URL
  if (!databaseUrl) {
    throw new Error('DATABASE_URL is required before using server database services.')
  }

  const connection = postgres(databaseUrl, {
    max: 10,
    idle_timeout: 20,
    connect_timeout: 10,
    prepare: false,
  })

  return drizzle(connection, { schema })
}

let cachedDatabase: ServerDatabase | undefined

/** Database access is server-only and lazy; the UI can run without any database configured. */
export const getServerDatabase = createServerOnlyFn(() => {
  cachedDatabase ??= createDatabase()
  return cachedDatabase
})
