import { defineConfig } from 'drizzle-kit'

export default defineConfig({
  schema: './src/server/db/schema.ts',
  out: './drizzle',
  dialect: 'postgresql',
  // Local, passwordless placeholder for generation only; migrate requires a reachable database.
  dbCredentials: {
    url: process.env.DATABASE_URL ?? 'postgres://localhost:5432/sultanix_business',
  },
  strict: true,
  verbose: true,
})
