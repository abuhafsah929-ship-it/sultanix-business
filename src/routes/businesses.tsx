import { createFileRoute } from '@tanstack/react-router'
import { AppShell } from '../components/app-shell'
import { BusinessManagementView } from '../modules/businesses/business-management-view'

export const Route = createFileRoute('/businesses')({
  component: BusinessesRoute,
})

function BusinessesRoute() {
  return <AppShell sectionLabel="Business management"><BusinessManagementView /></AppShell>
}
