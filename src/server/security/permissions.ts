export const permissionCatalog = {
  'business.read': 'View business workspace information',
  'business.manage': 'Manage business profile and configuration',
  'branch.read': 'View permitted branch information',
  'branch.manage': 'Create and manage branches',
  'membership.read': 'View business memberships',
  'membership.manage': 'Invite, suspend, and assign business members',
  'roles.manage': 'Create custom roles and assign permissions',
  'sales.read': 'View sales records',
  'sales.write': 'Create and update sales records',
  'customers.read': 'View customer records',
  'customers.write': 'Create and update customer records',
  'employees.read': 'View employee records',
  'employees.write': 'Create and update employee records',
  'inventory.read': 'View branch inventory',
  'inventory.write': 'Manage branch inventory',
  'finance.read': 'View financial records',
  'finance.write': 'Create and update financial records',
  'reports.read': 'View business reports',
  'audit.read': 'View business audit events',
} as const

export type PermissionCode = keyof typeof permissionCatalog
export const permissionCodes = Object.keys(permissionCatalog) as PermissionCode[]
