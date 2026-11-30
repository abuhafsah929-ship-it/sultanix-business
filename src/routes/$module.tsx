import { Link, createFileRoute } from '@tanstack/react-router'
import { ArrowLeft, ArrowUpRight, CheckCircle2, CircleDashed, LockKeyhole, Layers3 } from 'lucide-react'
import { AppShell } from '../components/app-shell'
import { getBusinessModule } from '../modules/registry'

export const Route = createFileRoute('/$module')({
  component: ModuleRoute,
})

function ModuleRoute() {
  const { module: moduleId } = Route.useParams()
  const module = getBusinessModule(moduleId)

  if (!module) {
    return <AppShell sectionLabel="Module not found"><div className="module-not-found"><p className="eyebrow">WORKSPACE</p><h1>Module not found</h1><p>This section isn’t part of the current product foundation.</p><Link to="/" className="back-link"><ArrowLeft size={16} /> Back to overview</Link></div></AppShell>
  }

  const ModuleIcon = module.icon
  return (
    <AppShell sectionLabel={module.label}>
      <div className="module-page">
        <div className="module-breadcrumb"><Link to="/">Overview</Link><span>/</span><strong>{module.label}</strong></div>
        <section className="module-hero">
          <div className="module-hero-icon"><ModuleIcon size={23} strokeWidth={1.7} /></div>
          <div>
            <p className="eyebrow">BUSINESS MODULE</p>
            <h1>{module.label}</h1>
            <p>{module.description}</p>
          </div>
          <span className="foundation-badge"><CircleDashed size={14} /> Foundation only</span>
        </section>

        <section className="module-placeholder panel">
          <div className="placeholder-orbit" aria-hidden="true"><span /><span /><span /><Layers3 size={27} /></div>
          <p className="panel-kicker">A THOUGHTFUL START</p>
          <h2>This workspace is taking shape.</h2>
          <p className="module-placeholder-copy">{module.label} has its own place in the product structure. Operational workflows and live data are not connected in this foundation.</p>
          <Link to="/" className="back-link"><ArrowLeft size={16} /> Return to overview</Link>
        </section>

        <section className="module-readiness-grid" aria-label="Module implementation status">
          <article className="readiness-card"><div className="readiness-card-top"><span className="readiness-icon"><Layers3 size={17} /></span><span className="readiness-status">In foundation</span></div><h3>Independent module boundary</h3><p>Navigation and route are registered separately from other business areas.</p></article>
          <article className="readiness-card"><div className="readiness-card-top"><span className="readiness-icon"><LockKeyhole size={17} /></span><span className="readiness-status is-planned">Planned</span></div><h3>Secure, scoped workflows</h3><p>Requires approved server-side identity, permissions, and tenant-scoped data access.</p></article>
          <article className="readiness-card"><div className="readiness-card-top"><span className="readiness-icon"><CheckCircle2 size={17} /></span><span className="readiness-status is-planned">Planned</span></div><h3>Operational data</h3><p>Database schema and real business records have not been configured.</p></article>
        </section>
        <a href="mailto:hello@sultanix.com" className="module-feedback-link">Share a product question <ArrowUpRight size={14} /></a>
      </div>
    </AppShell>
  )
}
