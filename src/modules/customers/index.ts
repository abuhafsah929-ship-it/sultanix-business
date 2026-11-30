import { UsersRound } from 'lucide-react'
import type { BusinessModule } from '../module-contract'

/** Customers module navigation and ownership boundary; workflows are not implemented yet. */
export const customersModule: BusinessModule = {
  id: 'customers', label: 'Customers', description: 'Customer records and relationship tools.', icon: UsersRound, group: 'workspace', status: 'foundation',
}
