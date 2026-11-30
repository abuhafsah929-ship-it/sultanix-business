import { ClipboardList } from 'lucide-react'
import type { BusinessModule } from '../module-contract'

/** Purchasing module navigation and ownership boundary; workflows are not implemented yet. */
export const purchasingModule: BusinessModule = {
  id: 'purchasing', label: 'Purchasing', description: 'Supplier and purchase-order workflows.', icon: ClipboardList, group: 'workspace', status: 'foundation',
}
