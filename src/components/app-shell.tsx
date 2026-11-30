import { Link } from '@tanstack/react-router'
import { ArrowUpRight, Building2, MapPin } from 'lucide-react'
import { useEffect, useState, type ReactNode } from 'react'
import { useBusinessWorkspace } from '../business/business-workspace-context'
import { isTheme, THEME_STORAGE_KEY, type Theme } from '../lib/theme'
import { AppHeader } from './app-header'
import { Sidebar } from './sidebar'

export function AppShell({ children, sectionLabel = 'Overview' }: { children: ReactNode; sectionLabel?: string }) {
  const [mobileNavOpen, setMobileNavOpen] = useState(false)
  const [theme, setTheme] = useState<Theme>('light')
  const workspace = useBusinessWorkspace()

  useEffect(() => {
    try {
      const savedTheme: unknown = window.localStorage.getItem(THEME_STORAGE_KEY)
      if (isTheme(savedTheme)) setTheme(savedTheme)
    } catch {
      // Private browsing settings may disable local storage; the in-memory toggle still works.
    }
  }, [])

  useEffect(() => {
    document.documentElement.dataset.theme = theme
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, theme)
    } catch {
      // Theme still applies for this session when persistence is unavailable.
    }
  }, [theme])

  return (
    <div className="app-shell">
      <Sidebar mobileOpen={mobileNavOpen} onClose={() => setMobileNavOpen(false)} />
      <div className="app-main">
        <AppHeader
          onMenuClick={() => setMobileNavOpen(true)}
          theme={theme}
          onToggleTheme={() => setTheme((current) => current === 'light' ? 'dark' : 'light')}
          sectionLabel={sectionLabel}
          mobileNavOpen={mobileNavOpen}
        />
        <div className="active-tenant-strip" role="status" aria-live="polite">
          <span className="tenant-strip-icon"><Building2 size={15} /></span>
          <span className="tenant-strip-caption">DEMO SCOPE</span>
          <strong>{workspace.isLoading ? 'Loading demo workspace…' : workspace.activeBusiness?.name ?? 'No business selected'}</strong>
          <span className="tenant-strip-divider">/</span>
          <MapPin size={13} className="tenant-branch-icon" />
          <strong>{workspace.activeBranch?.name ?? 'No active branch'}</strong>
          <span className="tenant-strip-local">Local sample data</span>
          <Link to="/businesses" className="tenant-manage-link">Manage <ArrowUpRight size={13} /></Link>
        </div>
        {workspace.storageNotice && <div className="workspace-storage-banner" role="status">{workspace.storageNotice}</div>}
        <main id="main-content" className="main-content">{children}</main>
      </div>
    </div>
  )
}
