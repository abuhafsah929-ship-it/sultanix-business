import { Settings2 } from 'lucide-react'
import type { BusinessModule } from '../module-contract'

/** Settings module navigation and ownership boundary; workflows are not implemented yet. */
export const settingsModule: BusinessModule = {
  id: 'settings', label: 'Settings', description: 'Business preferences and configuration.', icon: Settings2, group: 'administration', status: 'foundation',
}
