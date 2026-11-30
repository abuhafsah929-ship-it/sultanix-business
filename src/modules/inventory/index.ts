import { Boxes } from 'lucide-react'
import type { BusinessModule } from '../module-contract'

/** Inventory module navigation and ownership boundary; workflows are not implemented yet. */
export const inventoryModule: BusinessModule = {
  id: 'inventory', label: 'Inventory', description: 'Stock visibility across your branches.', icon: Boxes, group: 'workspace', status: 'foundation',
}
