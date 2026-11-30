import { Link } from '@tanstack/react-router'
import { Bell, ChevronDown, Menu, Moon, Search, Sun } from 'lucide-react'
import type { Theme } from '../lib/theme'

interface AppHeaderProps {
  onMenuClick: () => void
  theme: Theme
  onToggleTheme: () => void
  sectionLabel: string
  mobileNavOpen: boolean
}

export function AppHeader({ onMenuClick, theme, onToggleTheme, sectionLabel, mobileNavOpen }: AppHeaderProps) {
  const nextTheme = theme === 'light' ? 'dark' : 'light'

  return (
    <header className="app-header">
      <div className="header-left">
        <button className="icon-button mobile-menu-button" onClick={onMenuClick} aria-label="Open navigation menu" aria-expanded={mobileNavOpen} aria-controls="primary-navigation">
          <Menu size={20} />
        </button>
        <div className="breadcrumb"><span>Workspace</span><span className="breadcrumb-slash">/</span><strong>{sectionLabel}</strong></div>
        <Link className="mobile-brand" to="/" aria-label="SULTANIX Business overview">
          <span className="mobile-brand-mark" aria-hidden="true"><svg viewBox="0 0 40 40" fill="none"><path d="M20 3.5 24.3 15.7 36.5 20l-12.2 4.3L20 36.5l-4.3-12.2L3.5 20l12.2-4.3L20 3.5Z" fill="currentColor"/><path d="M20 10.2 23.1 17l6.7 3-6.7 3.1-3.1 6.7-3-6.7-6.8-3.1 6.8-3 3-6.8Z" fill="#fff" opacity=".78"/><circle cx="20" cy="20" r="2.1" fill="currentColor"/></svg></span>
          <span className="mobile-brand-name">SULTANIX</span>
        </Link>
      </div>

      <div className="header-actions">
        <button className="search-trigger" type="button" disabled title="Search is a visual placeholder in this foundation" aria-label="Search is not available yet">
          <Search size={16} strokeWidth={1.8} />
          <span>Search</span>
          <kbd>⌘ K</kbd>
        </button>
        <span className="header-divider search-divider" />
        <button className="scope-selector" type="button" disabled aria-label="Business selector placeholder: Demo business" title="Business selector placeholder — no business data is connected">
          <span className="scope-icon business-scope" aria-hidden="true"><span>S</span></span>
          <span className="scope-copy"><span className="scope-label">BUSINESS</span><span className="scope-value">Demo business</span></span>
          <ChevronDown size={15} />
        </button>
        <span className="header-divider" />
        <button className="scope-selector branch-selector" type="button" disabled aria-label="Branch selector placeholder: Lagos, Ikeja" title="Branch selector placeholder — no branch data is connected">
          <span className="scope-icon branch-scope" aria-hidden="true"><span /></span>
          <span className="scope-copy"><span className="scope-label">BRANCH</span><span className="scope-value">Lagos · Ikeja</span></span>
          <ChevronDown size={15} />
        </button>
        <span className="header-divider header-divider-wide" />
        <button
          className="icon-button header-icon theme-toggle"
          type="button"
          onClick={onToggleTheme}
          aria-label={`Switch to ${nextTheme} theme`}
          aria-pressed={theme === 'dark'}
          title={`Switch to ${nextTheme} theme`}
        >
          {theme === 'light' ? <Moon size={17} strokeWidth={1.8} /> : <Sun size={17} strokeWidth={1.8} />}
        </button>
        <button className="icon-button header-icon notification-button" type="button" disabled aria-label="Notifications are not connected yet" title="Notifications are not connected yet">
          <Bell size={18} strokeWidth={1.8} />
        </button>
        <div className="user-avatar" title="Sample profile placeholder" aria-label="Sample profile placeholder">JD</div>
      </div>
    </header>
  )
}
