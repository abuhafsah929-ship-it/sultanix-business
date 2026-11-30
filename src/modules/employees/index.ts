import { ContactRound } from 'lucide-react'
import type { BusinessModule } from '../module-contract'

/** Employees module navigation and ownership boundary; workflows are not implemented yet. */
export const employeesModule: BusinessModule = {
  id: 'employees', label: 'Employees', description: 'Team and workforce administration.', icon: ContactRound, group: 'workspace', status: 'foundation',
}
