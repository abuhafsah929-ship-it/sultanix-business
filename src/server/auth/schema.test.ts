import { getAuthTables } from 'better-auth/db'
import { getTableConfig } from 'drizzle-orm/pg-core'
import { describe, expect, it } from 'vitest'
import { authSchema, betterAuthSchema } from './schema'

type AuthModel = ReturnType<typeof getAuthTables>[keyof ReturnType<typeof getAuthTables>]

function expectedSqlType(field: { type: unknown; bigint?: boolean }): string {
  if (field.type === 'string') return 'text'
  if (field.type === 'boolean') return 'boolean'
  if (field.type === 'date') return 'timestamp with time zone'
  if (field.type === 'number') return field.bigint ? 'bigint' : 'integer'
  throw new Error(`Unhandled Better Auth field type: ${JSON.stringify(field.type)}`)
}

describe('Better Auth PostgreSQL schema compatibility', () => {
  it('matches installed Better Auth fields, SQL types, nullability, indexes, and references', () => {
    const models = getAuthTables({
      session: { storeSessionInDatabase: true },
      verification: { storeInDatabase: true },
      rateLimit: { enabled: true, storage: 'database' },
    } as Parameters<typeof getAuthTables>[0])
    expect(Object.keys(betterAuthSchema).sort()).toEqual(Object.keys(models).sort())

    for (const [modelName, model] of Object.entries(models)) {
      const table = betterAuthSchema[modelName as keyof typeof betterAuthSchema]
      const tableConfig = getTableConfig(table)
      const columns = new Map(tableConfig.columns.map((column) => [column.name, column]))
      expect(tableConfig.schema, `${modelName} schema`).toBe('auth')
      expect(tableConfig.name).toBe(modelName)

      const expectedFields = new Set(['id'])
      for (const [field, definition] of Object.entries(model.fields)) {
        const columnName = definition.fieldName ?? field
        expectedFields.add(columnName)
        const column = columns.get(columnName)
        expect(column, `${modelName}.${field} exists`).toBeDefined()
        expect(column!.getSQLType(), `${modelName}.${field} SQL type`).toBe(expectedSqlType(definition))
        expect(column!.notNull, `${modelName}.${field} nullability`).toBe(definition.required === true)
      }
      expect([...columns.keys()].sort(), `${modelName} exact columns`).toEqual([...expectedFields].sort())

      const id = columns.get('id')
      expect(id?.getSQLType(), `${modelName}.id type`).toBe('text')
      expect(id?.notNull, `${modelName}.id nullability`).toBe(true)
      expect(id?.primary, `${modelName}.id primary key`).toBe(true)

      const expectedIndexes = Object.entries(model.fields)
        .filter(([, definition]) => definition.index || definition.unique)
        .map(([field, definition]) => ({
          field: definition.fieldName ?? field,
          unique: definition.unique === true,
        }))
      expect(tableConfig.indexes, `${modelName} index count`).toHaveLength(expectedIndexes.length)
      for (const expected of expectedIndexes) {
        expect(tableConfig.indexes.some((index) =>
          index.config.unique === expected.unique
          && index.config.columns.length === 1
          && (index.config.columns[0] as { name?: string } | undefined)?.name === expected.field,
        ), `${modelName}.${expected.field} index (unique=${expected.unique})`).toBe(true)
      }

      const expectedReferences = Object.entries(model.fields)
        .filter(([, definition]) => definition.references)
        .map(([field, definition]) => ({
          field: definition.fieldName ?? field,
          reference: definition.references!,
        }))
      expect(tableConfig.foreignKeys, `${modelName} foreign-key count`).toHaveLength(expectedReferences.length)
      for (const expected of expectedReferences) {
        const foreignKey = tableConfig.foreignKeys.find((candidate) => {
          const reference = candidate.reference()
          const foreignTable = getTableConfig(reference.foreignTable)
          return reference.columns.map((column) => column.name).join(',') === expected.field
            && foreignTable.name === expected.reference.model
            && reference.foreignColumns.map((column) => column.name).join(',') === expected.reference.field
        })
        expect(foreignKey, `${modelName}.${expected.field} reference`).toBeDefined()
        expect(foreignKey!.onDelete, `${modelName}.${expected.field} onDelete`).toBe(expected.reference.onDelete)
      }
    }
  })

  it('keeps every Better Auth model in the dedicated PostgreSQL auth schema with RLS enabled', () => {
    expect(authSchema.schemaName).toBe('auth')
    for (const [modelName, table] of Object.entries(betterAuthSchema)) {
      const config = getTableConfig(table)
      expect(config.schema, modelName).toBe('auth')
      expect(config.enableRLS, `${modelName} RLS`).toBe(true)
    }
  })
})
