import { ShoppingCart } from 'lucide-react'
import type { BusinessModule } from '../module-contract'

/** Sales module navigation and ownership boundary; workflows are not implemented yet. */
export const salesModule: BusinessModule = {
  id: 'sales', label: 'Sales', description: 'Sales operations and order workflows.', icon: ShoppingCart, group: 'workspace', status: 'foundation',
}
