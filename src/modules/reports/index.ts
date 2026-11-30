import { BarChart3 } from 'lucide-react'
import type { BusinessModule } from '../module-contract'

/** Reports module navigation and ownership boundary; workflows are not implemented yet. */
export const reportsModule: BusinessModule = {
  id: 'reports', label: 'Reports', description: 'Business reporting and analysis.', icon: BarChart3, group: 'workspace', status: 'foundation',
}
