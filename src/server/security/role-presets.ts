import { permissionCodes, type PermissionCode } from './permissions'

export type BuiltInRoleName =
  | 'Owner'
  | 'Administrator'
  | 'Manager'
  | 'Accountant'
  | 'Sales Staff'
  | 'Inventory Officer'
  | 'Viewer'

export interface BuiltInRolePreset {
  systemKey: string
  name: BuiltInRoleName
  description: string
  permissions: readonly PermissionCode[]
}

const readWorkspace: readonly PermissionCode[] = [
  'business.read', 'branch.read', 'sales.read', 'customers.read',
  'employees.read', 'inventory.read', 'reports.read',
]

/** Templates only: provisioning code must assign these within each business. */
export const builtInRolePresets: readonly BuiltInRolePreset[] = [
  {
    systemKey: 'owner',
    name: 'Owner',
    description: 'Full operational and administration access for this business.',
    permissions: permissionCodes,
  },
  {
    systemKey: 'administrator', name: 'Administrator',
    description: 'Business administration and day-to-day operational access.',
    permissions: [
      ...readWorkspace, 'business.manage', 'branch.manage', 'membership.manage', 'roles.manage',
      'sales.write', 'customers.write', 'employees.write', 'inventory.write', 'finance.write',
    ],
  },
  {
    systemKey: 'manager', name: 'Manager',
    description: 'Branch operations and team coordination without financial administration.',
    permissions: [
      'business.read', 'branch.read', 'membership.read', 'sales.read', 'sales.write',
      'customers.read', 'customers.write', 'employees.read', 'employees.write',
      'inventory.read', 'inventory.write', 'reports.read',
    ],
  },
  {
    systemKey: 'accountant', name: 'Accountant',
    description: 'Financial records and reports for assigned branches.',
    permissions: ['business.read', 'branch.read', 'finance.read', 'finance.write', 'reports.read', 'audit.read'],
  },
  {
    systemKey: 'sales_staff', name: 'Sales Staff',
    description: 'Sales and customer workflows for assigned branches.',
    permissions: ['business.read', 'branch.read', 'sales.read', 'sales.write', 'customers.read', 'customers.write'],
  },
  {
    systemKey: 'inventory_officer', name: 'Inventory Officer',
    description: 'Stock operations for assigned branches.',
    permissions: ['business.read', 'branch.read', 'inventory.read', 'inventory.write', 'reports.read'],
  },
  {
    systemKey: 'viewer', name: 'Viewer',
    description: 'Read-only access to permitted business and branch records.',
    permissions: readWorkspace,
  },
]
