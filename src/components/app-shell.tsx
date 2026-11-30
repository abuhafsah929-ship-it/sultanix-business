import { useEffect, useState, type ReactNode } from 'react'
import { isTheme, THEME_STORAGE_KEY, type Theme } from '../lib/theme'
import { AppHeader } from './app-header'
import { Sidebar } from './sidebar'

export function AppShell({ children, sectionLabel = 'Overview' }: { children: ReactNode; sectionLabel?: string }) {
  const [mobileNavOpen, setMobileNavOpen] = useState(false)
  const [theme, setTheme] = useState<Theme>('light')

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
        <main id="main-content" className="main-content">{children}</main>
      </div>
    </div>
  )
}
