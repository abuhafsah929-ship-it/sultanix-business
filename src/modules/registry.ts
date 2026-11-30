import { LayoutDashboard } from 'lucide-react'
import type { BusinessModule, BusinessModuleId } from './module-contract'
import { customersModule } from './customers'
import { employeesModule } from './employees'
import { financeModule } from './finance'
import { inventoryModule } from './inventory'
import { purchasingModule } from './purchasing'
import { reportsModule } from './reports'
import { salesModule } from './sales'
import { settingsModule } from './settings'

export type { BusinessModule, BusinessModuleId } from './module-contract'

export const overviewNavigation = {
  label: 'Overview',
  href: '/',
  icon: LayoutDashboard,
} as const

/** Composes independently owned module definitions for shared navigation and routes. */
export const businessModules: readonly BusinessModule[] = [
  salesModule,
  inventoryModule,
  customersModule,
  financeModule,
  purchasingModule,
  employeesModule,
  reportsModule,
  settingsModule,
]

export function getBusinessModule(id: string): BusinessModule | undefined {
  return businessModules.find((module) => module.id === id)
}

export function isBusinessModuleId(id: string): id is BusinessModuleId {
  return businessModules.some((module) => module.id === id)
}
