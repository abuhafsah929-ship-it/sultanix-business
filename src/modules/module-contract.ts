import type { LucideIcon } from 'lucide-react'

export type BusinessModuleId =
  | 'sales'
  | 'inventory'
  | 'customers'
  | 'finance'
  | 'purchasing'
  | 'employees'
  | 'reports'
  | 'settings'

export interface BusinessModule {
  id: BusinessModuleId
  label: string
  description: string
  icon: LucideIcon
  group: 'workspace' | 'administration'
  status: 'foundation'
}
