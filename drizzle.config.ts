import { defineConfig } from 'drizzle-kit'
import './scripts/drizzle-command-guard.mjs'

export default defineConfig({
  schema: ['./src/server/db/schema.ts', './src/server/auth/schema.ts'],
  out: './drizzle',
  dialect: 'postgresql',
  // Migrations use only the explicitly separate migration connection. Generation is static.
  dbCredentials: {
    url: process.env.MIGRATION_DATABASE_URL ?? 'postgres://localhost:5432/sultanix_business',
  },
  strict: true,
  verbose: true,
})
