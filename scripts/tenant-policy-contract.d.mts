export interface TenantPolicyRow {
  schemaname: string
  tablename: string
  policyname: string
  cmd: string
  roles: string[]
  permissive: boolean | 'PERMISSIVE' | 'RESTRICTIVE'
  qual: string | null
  with_check: string | null
}

export interface TenantRelationSecurityRow {
  object_name: string
  relkind: string
  relrowsecurity: boolean
  relforcerowsecurity: boolean
}

export const TENANT_POLICY_CONTRACT: TenantPolicyRow[]
export const TENANT_TABLE_INVENTORY: string[]
export function assertTenantPolicyCatalog(rows: TenantPolicyRow[]): void
export function assertTenantRelationSecurity(rows: TenantRelationSecurityRow[]): void
