import { Link } from '@tanstack/react-router'
import { ArrowUpRight, Building2, CircleHelp, PanelLeftClose } from 'lucide-react'
import { businessModules, overviewNavigation } from '../modules/registry'
import { Brand } from './brand'

interface SidebarProps {
  mobileOpen: boolean
  onClose: () => void
}

export function Sidebar({ mobileOpen, onClose }: SidebarProps) {
  return (
    <>
      <button
        className={`sidebar-scrim${mobileOpen ? ' is-visible' : ''}`}
        aria-label="Close navigation menu"
        onClick={onClose}
        tabIndex={mobileOpen ? 0 : -1}
      />
      <aside id="primary-navigation" className={`sidebar${mobileOpen ? ' is-open' : ''}`} aria-label="Main navigation" onKeyDown={(event) => { if (event.key === 'Escape') onClose() }}>
        <div className="sidebar-top">
          <Brand />
          <button className="icon-button sidebar-close" onClick={onClose} aria-label="Close navigation menu">
            <PanelLeftClose size={18} />
          </button>
        </div>

        <div className="workspace-label">WORKSPACE</div>
        <nav className="nav-list" aria-label="Workspace">
          <Link to={overviewNavigation.href} activeOptions={{ exact: true }} className="nav-link" activeProps={{ className: 'nav-link is-active' }} onClick={onClose}>
            <overviewNavigation.icon size={18} strokeWidth={1.8} />
            <span>{overviewNavigation.label}</span>
            <span className="nav-current-dot" aria-hidden="true" />
          </Link>
          {businessModules.filter((module) => module.group === 'workspace').map((module) => (
            <Link
              key={module.id}
              to="/$module"
              params={{ module: module.id }}
              activeOptions={{ exact: true }}
              className="nav-link"
              activeProps={{ className: 'nav-link is-active' }}
              onClick={onClose}
            >
              <module.icon size={18} strokeWidth={1.8} />
              <span>{module.label}</span>
            </Link>
          ))}
        </nav>

        <div className="sidebar-bottom">
          <div className="sidebar-bottom-rule" />
          <Link to="/businesses" className="nav-link" activeOptions={{ exact: true }} activeProps={{ className: 'nav-link is-active' }} onClick={onClose}>
            <Building2 size={18} strokeWidth={1.8} />
            <span>Business & branches</span>
          </Link>
          {businessModules.filter((module) => module.group === 'administration').map((module) => (
            <Link key={module.id} to="/$module" params={{ module: module.id }} className="nav-link" activeProps={{ className: 'nav-link is-active' }} onClick={onClose}>
              <module.icon size={18} strokeWidth={1.8} />
              <span>{module.label}</span>
            </Link>
          ))}
          <a className="nav-link" href="mailto:hello@sultanix.com" aria-label="Contact support">
            <CircleHelp size={18} strokeWidth={1.8} />
            <span>Help & support</span>
            <ArrowUpRight className="external-icon" size={13} />
          </a>
          <div className="sidebar-footnote">A clearer view of business.</div>
        </div>
      </aside>
    </>
  )
}
