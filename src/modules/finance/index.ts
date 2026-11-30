import { WalletCards } from 'lucide-react'
import type { BusinessModule } from '../module-contract'

/** Finance module navigation and ownership boundary; workflows are not implemented yet. */
export const financeModule: BusinessModule = {
  id: 'finance', label: 'Finance', description: 'Financial tracking and reconciliation tools.', icon: WalletCards, group: 'workspace', status: 'foundation',
}
