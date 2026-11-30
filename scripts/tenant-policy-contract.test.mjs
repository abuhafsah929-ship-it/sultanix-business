import { describe, expect, it } from 'vitest'
import {
  assertTenantPolicyCatalog,
  assertTenantRelationSecurity,
  TENANT_POLICY_CONTRACT,
  TENANT_TABLE_INVENTORY,
} from './tenant-policy-contract.mjs'

describe('tenant RLS catalog contract', () => {
  it('accepts the complete exact tenant policy inventory', () => {
    expect(() => assertTenantPolicyCatalog(TENANT_POLICY_CONTRACT.map((row) => ({ ...row, roles: [...row.roles] }))))
      .not.toThrow()
  })

  it.each([
    ['missing policy', (rows) => rows.slice(1)],
    ['extra policy', (rows) => [...rows, { ...rows[0], policyname: 'unexpected_policy' }]],
    ['altered command', (rows) => rows.map((row, index) => index === 0 ? { ...row, cmd: 'SELECT' } : row)],
    ['altered role', (rows) => rows.map((row, index) => index === 0 ? { ...row, roles: ['PUBLIC'] } : row)],
    ['altered expression', (rows) => rows.map((row, index) => index === 0 ? { ...row, qual: 'false' } : row)],
    ['restrictive policy', (rows) => rows.map((row, index) => index === 0 ? { ...row, permissive: 'RESTRICTIVE' } : row)],
  ])('rejects %s', (_label, mutate) => {
    const actual = TENANT_POLICY_CONTRACT.map((row) => ({ ...row, roles: [...row.roles] }))
    expect(() => assertTenantPolicyCatalog(mutate(actual))).toThrow(/do not exactly match|incomplete/)
  })

  it('rejects regrouped audit predicates that can bypass audit.read for branchless rows', () => {
    const actual = TENANT_POLICY_CONTRACT.map((row) => ({ ...row, roles: [...row.roles] }))
      .map((row) => row.policyname === 'audit_events_read'
        ? {
            ...row,
            qual: row.qual.replace(
              '(branch_id IS NULL OR branch_id = sultanix.current_branch_id())',
              'branch_id IS NULL OR branch_id = sultanix.current_branch_id()',
            ),
          }
        : row)
    expect(() => assertTenantPolicyCatalog(actual)).toThrow(/do not exactly match/)
  })

  it('preserves case, whitespace, and parentheses inside SQL string literals', () => {
    const actual = TENANT_POLICY_CONTRACT.map((row) => ({ ...row, roles: [...row.roles] }))
      .map((row) => row.policyname === 'businesses_read'
        ? { ...row, qual: row.qual.replace("'business.read'", "'business. (read)'") }
        : row)
    expect(() => assertTenantPolicyCatalog(actual)).toThrow(/do not exactly match/)
  })

  it('requires exactly the protected table inventory with enabled and forced RLS', () => {
    const safe = TENANT_TABLE_INVENTORY.map((object_name) => ({
      object_name, relkind: 'r', relrowsecurity: true, relforcerowsecurity: true,
    }))
    expect(() => assertTenantRelationSecurity(safe)).not.toThrow()
    expect(() => assertTenantRelationSecurity(safe.map((row, index) => index === 0
      ? { ...row, relforcerowsecurity: false } : row))).toThrow(/ENABLE ROW LEVEL SECURITY plus FORCE/)
    expect(() => assertTenantRelationSecurity(safe.slice(1))).toThrow(/exactly match/)
    expect(() => assertTenantRelationSecurity([...safe, {
      object_name: 'public.unexpected', relkind: 'r', relrowsecurity: true, relforcerowsecurity: true,
    }])).toThrow(/exactly match/)
  })
})
