import { Link } from '@tanstack/react-router'
import { Bell, Building2, ChevronDown, Menu, Moon, Search, Sun } from 'lucide-react'
import { useState } from 'react'
import { useBusinessWorkspace } from '../business/business-workspace-context'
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
  const workspace = useBusinessWorkspace()
  const [scopeError, setScopeError] = useState('')

  const changeBusiness = (businessId: string) => {
    try {
      workspace.selectBusiness(businessId)
      setScopeError('')
    } catch (error) {
      setScopeError(error instanceof Error ? error.message : 'Business selection could not be changed.')
    }
  }
  const changeBranch = (branchId: string) => {
    try {
      workspace.selectBranch(branchId)
      setScopeError('')
    } catch (error) {
      setScopeError(error instanceof Error ? error.message : 'Branch selection could not be changed.')
    }
  }

  return (
    <header className="app-header">
      <div className="header-left">
        <button className="icon-button mobile-menu-button" type="button" onClick={onMenuClick} aria-label="Open navigation menu" aria-expanded={mobileNavOpen} aria-controls="primary-navigation">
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
          <Search size={16} strokeWidth={1.8} /><span>Search</span><kbd>⌘ K</kbd>
        </button>
        <span className="header-divider search-divider" />
        <div className="scope-selector business-scope-selector">
          <span className="scope-icon business-scope" aria-hidden="true"><Building2 size={16} /></span>
          <span className="scope-copy">
            <span className="scope-label">BUSINESS</span>
            <select className="scope-select" aria-label="Select active business" value={workspace.activeBusiness?.id ?? ''} disabled={workspace.isLoading || workspace.state.businesses.length === 0} onChange={(event) => changeBusiness(event.target.value)}>
              {workspace.state.businesses.length === 0 ? <option value="">Add a business</option> : workspace.state.businesses.map((business) => <option key={business.id} value={business.id}>{business.name}</option>)}
            </select>
          </span>
          <ChevronDown className="scope-chevron" size={14} aria-hidden="true" />
        </div>
        <span className="header-divider" />
        <div className="scope-selector branch-selector">
          <span className="scope-icon branch-scope" aria-hidden="true"><span /></span>
          <span className="scope-copy">
            <span className="scope-label">BRANCH</span>
            <select className="scope-select" aria-label="Select active branch" value={workspace.activeBranch?.id ?? ''} disabled={workspace.isLoading || !workspace.activeBusiness || workspace.activeBusiness.branches.every((branch) => branch.status !== 'active')} onChange={(event) => changeBranch(event.target.value)}>
              {!workspace.activeBusiness || workspace.activeBusiness.branches.every((branch) => branch.status !== 'active')
                ? <option value="">No active branch</option>
                : workspace.activeBusiness.branches.filter((branch) => branch.status === 'active').map((branch) => <option key={branch.id} value={branch.id}>{branch.name}</option>)}
            </select>
          </span>
          <ChevronDown className="scope-chevron" size={14} aria-hidden="true" />
        </div>
        <span className="header-divider header-divider-wide" />
        <button className="icon-button header-icon theme-toggle" type="button" onClick={onToggleTheme} aria-label={`Switch to ${nextTheme} theme`} aria-pressed={theme === 'dark'} title={`Switch to ${nextTheme} theme`}>
          {theme === 'light' ? <Moon size={17} strokeWidth={1.8} /> : <Sun size={17} strokeWidth={1.8} />}
        </button>
        <button className="icon-button header-icon notification-button" type="button" disabled aria-label="Notifications are not connected yet" title="Notifications are not connected yet"><Bell size={18} strokeWidth={1.8} /></button>
        <div className="user-avatar" title="Sample demo profile placeholder" aria-label="Sample demo profile placeholder">DEMO</div>
      </div>
      {scopeError && <span className="sr-only" role="alert">{scopeError}</span>}
    </header>
  )
}
