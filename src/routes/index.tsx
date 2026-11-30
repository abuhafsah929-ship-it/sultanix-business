import { createFileRoute } from '@tanstack/react-router'
import { AppShell } from '../components/app-shell'
import { DashboardView } from '../modules/dashboard/dashboard-view'

export const Route = createFileRoute('/')({
  component: OverviewRoute,
})

function OverviewRoute() {
  return <AppShell><DashboardView /></AppShell>
}
