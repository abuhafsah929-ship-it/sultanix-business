import { useState, type FormEvent, type ReactNode } from 'react'
import {
  ArrowLeft,
  ArrowRight,
  Building2,
  Check,
  CheckCircle2,
  CircleHelp,
  MapPin,
  Plus,
  Store,
  X,
} from 'lucide-react'
import { useBusinessWorkspace } from '../../business/business-workspace-context'
import {
  INDUSTRIES,
  SUPPORTED_CURRENCIES,
  validateBranchDraft,
  validateBusinessDraft,
  WorkspaceInputError,
  type BranchDraft,
  type BusinessDraft,
  type DemoBusiness,
  type FieldErrors,
} from '../../business/workspace-model'

const EMPTY_BUSINESS: BusinessDraft = { name: '', industry: '', currency: 'NGN' }
const EMPTY_BRANCH: BranchDraft = { name: '', code: '', city: '' }

export function BusinessManagementView() {
  const workspace = useBusinessWorkspace()
  const [showOnboarding, setShowOnboarding] = useState(false)
  const [editingBusiness, setEditingBusiness] = useState(false)
  const [branchEditor, setBranchEditor] = useState<{ branchId?: string; draft: BranchDraft } | null>(null)
  const [notice, setNotice] = useState<string | null>(null)

  if (showOnboarding) {
    return (
      <OnboardingFlow
        onCancel={() => setShowOnboarding(false)}
        onCreated={(name) => {
          setShowOnboarding(false)
          setEditingBusiness(false)
          setNotice(`${name} is ready in this demo workspace.`)
        }}
      />
    )
  }

  const businesses = workspace.state.businesses
  const activeBusiness = workspace.activeBusiness
  const branchCount = activeBusiness?.branches.length ?? 0

  return (
    <div className="business-management-page">
      <div className="sample-data-note" role="note">
        <span className="sample-note-dot" />
        <span><strong>Demo workspace</strong><span className="sample-note-separator">·</span> Local sample data only — no signed-in account or backend is connected</span>
      </div>

      {notice && <div className="workspace-success" role="status"><CheckCircle2 size={17} />{notice}<button type="button" aria-label="Dismiss message" onClick={() => setNotice(null)}><X size={15} /></button></div>}

      <section className="business-page-heading">
        <div>
          <p className="eyebrow">ACCOUNT WORKSPACE</p>
          <h1>Business management</h1>
          <p className="page-subtitle">Keep each business and its branches organized in one local demo profile.</p>
        </div>
        <button className="button-primary business-add-button" type="button" disabled={workspace.isLoading} onClick={() => { setNotice(null); setShowOnboarding(true) }}>
          <Plus size={17} /> Add a business
        </button>
      </section>

      {workspace.isLoading ? (
        <div className="business-loading panel" role="status"><span className="loading-spinner" />Loading your demo workspace…</div>
      ) : businesses.length === 0 ? (
        <section className="business-empty panel">
          <span className="business-empty-icon"><Building2 size={24} /></span>
          <p className="panel-kicker">A FRESH START</p>
          <h2>No businesses in this demo workspace yet</h2>
          <p>Create a sample business and its first branch to explore the management flow. This stays in this browser only.</p>
          <button type="button" className="button-primary" onClick={() => setShowOnboarding(true)}><Plus size={16} /> Create your first demo business</button>
        </section>
      ) : (
        <>
          <div className="business-overview-stats" aria-label="Demo workspace summary">
            <SummaryStat label="Businesses" value={businesses.length} icon={<Building2 size={16} />} />
            <SummaryStat label="Branches in selected business" value={branchCount} icon={<Store size={16} />} />
            <SummaryStat label="Active business" value={activeBusiness?.name ?? 'Not selected'} icon={<CheckCircle2 size={16} />} compact />
          </div>

          <div className="business-management-grid">
            <section className="business-roster panel" aria-labelledby="business-roster-heading">
              <div className="section-card-heading">
                <div><p className="panel-kicker">YOUR DEMO PORTFOLIO</p><h2 id="business-roster-heading">Businesses</h2></div>
                <span className="count-pill">{businesses.length} total</span>
              </div>
              <p className="business-roster-copy">Switching businesses also resets the branch selection to one that belongs to that business.</p>
              <div className="business-card-list">
                {businesses.map((business) => (
                  <BusinessChoiceCard
                    key={business.id}
                    business={business}
                    selected={business.id === activeBusiness?.id}
                    onSelect={() => {
                      try {
                        workspace.selectBusiness(business.id)
                        setEditingBusiness(false)
                        setBranchEditor(null)
                        setNotice(null)
                      } catch (error) {
                        setNotice(error instanceof Error ? error.message : 'Business could not be selected.')
                      }
                    }}
                  />
                ))}
              </div>
              <div className="business-roster-footer"><CircleHelp size={15} /><span>These businesses are saved only in this browser as demo data.</span></div>
            </section>

            {activeBusiness ? (
              <section className="business-detail panel" aria-labelledby="active-business-heading">
                <div className="business-detail-topline">
                  <div className="business-detail-identity">
                    <span className="business-avatar"><Building2 size={21} /></span>
                    <div><p className="panel-kicker">ACTIVE BUSINESS</p><h2 id="active-business-heading">{activeBusiness.name}</h2></div>
                  </div>
                  <div className="business-detail-header-actions">
                    <button type="button" className="text-action" onClick={() => { setEditingBusiness((current) => !current); setBranchEditor(null) }}>{editingBusiness ? 'Close editor' : 'Edit details'}</button>
                    <span className="active-scope-badge"><span /> Selected</span>
                  </div>
                </div>
                {editingBusiness && <BusinessEditor business={activeBusiness} onCancel={() => setEditingBusiness(false)} onSave={(draft) => {
                  workspace.updateBusiness(draft)
                  setEditingBusiness(false)
                  setNotice('Business details updated in this demo workspace.')
                }} />}
                <div className="business-facts">
                  <Fact label="Industry" value={activeBusiness.industry} />
                  <Fact label="Currency" value={`${activeBusiness.currency} · ${currencyName(activeBusiness.currency)}`} />
                  <Fact label="Created in demo" value={formatDemoDate(activeBusiness.createdAt)} />
                </div>

                <div className="business-section-rule" />
                <div className="section-card-heading branch-heading">
                  <div><p className="panel-kicker">LOCATIONS</p><h3>Branches</h3></div>
                  <button type="button" className="button-secondary" onClick={() => { setBranchEditor({ draft: EMPTY_BRANCH }); setNotice(null) }}><Plus size={15} /> Add branch</button>
                </div>
                <p className="business-roster-copy">Every branch shown here belongs to <strong>{activeBusiness.name}</strong>.</p>

                {branchEditor && (
                  <BranchEditor
                    key={`${activeBusiness.id}:${branchEditor.branchId ?? 'new'}`}
                    business={activeBusiness}
                    branchId={branchEditor.branchId}
                    initial={branchEditor.draft}
                    onCancel={() => setBranchEditor(null)}
                    onSave={(draft) => {
                      if (branchEditor.branchId) workspace.updateBranch(branchEditor.branchId, draft)
                      else workspace.addBranch(draft)
                      setBranchEditor(null)
                      setNotice(branchEditor.branchId ? 'Branch details updated.' : 'Branch added and selected.')
                    }}
                  />
                )}

                {activeBusiness.branches.length === 0 ? (
                  <div className="branch-empty-state"><Store size={18} /><span>No branches yet. Add a branch to establish a demo location.</span></div>
                ) : (
                  <div className="branch-list">
                    {activeBusiness.branches.map((branch) => {
                      const selected = branch.id === workspace.activeBranch?.id
                      return (
                        <article className={`branch-card${selected ? ' is-selected' : ''}${branch.status === 'inactive' ? ' is-inactive' : ''}`} key={branch.id}>
                          <span className="branch-card-icon"><Store size={18} /></span>
                          <div className="branch-card-main">
                            <div className="branch-card-title"><strong>{branch.name}</strong><span className={`branch-status-pill ${branch.status}`}>{branch.status}</span></div>
                            <div className="branch-card-meta"><span className="branch-code">{branch.code}</span>{branch.city && <><span className="meta-divider">·</span><MapPin size={12} /><span>{branch.city}</span></>}</div>
                            {selected && <span className="branch-selected-label"><Check size={12} /> Current branch</span>}
                          </div>
                          <div className="branch-card-actions">
                            {branch.status === 'active' && !selected && <button type="button" className="text-action" onClick={() => { workspace.selectBranch(branch.id); setNotice(`Current branch is now ${branch.name}.`) }}>Make current</button>}
                            {branch.status === 'inactive' && <button type="button" className="text-action" onClick={() => { workspace.setBranchStatus(branch.id, 'active'); setNotice(`${branch.name} is active again.`) }}>Activate</button>}
                            <button type="button" className="icon-button branch-edit-button" aria-label={`Edit ${branch.name}`} title={`Edit ${branch.name}`} onClick={() => setBranchEditor({ branchId: branch.id, draft: { name: branch.name, code: branch.code, city: branch.city } })}>✎</button>
                            {branch.status === 'active' && <button type="button" className="text-action subtle-action" onClick={() => {
                              try {
                                workspace.setBranchStatus(branch.id, 'inactive')
                                setNotice(`${branch.name} was marked inactive.`)
                              } catch (error) {
                                setNotice(error instanceof Error ? error.message : 'Branch status could not be changed.')
                              }
                            }}>Deactivate</button>}
                          </div>
                        </article>
                      )
                    })}
                  </div>
                )}

                <div className="business-detail-footer">
                  <span><span className="scope-dot" />Active scope</span>
                  <strong>{activeBusiness.name} <span>/</span> {workspace.activeBranch?.name ?? 'No active branch'}</strong>
                </div>
              </section>
            ) : (
              <div className="business-empty panel"><h2>Select a business</h2><p>Choose a business from your demo portfolio to manage its branches.</p></div>
            )}
          </div>
        </>
      )}

      {workspace.storageNotice && <p className="workspace-storage-notice" role="status">{workspace.storageNotice}</p>}
    </div>
  )
}

function SummaryStat({ label, value, icon, compact = false }: { label: string; value: string | number; icon: ReactNode; compact?: boolean }) {
  return <article className={`business-summary-stat${compact ? ' compact' : ''}`}><span className="summary-stat-icon">{icon}</span><div><span>{label}</span><strong>{value}</strong></div></article>
}

function BusinessChoiceCard({ business, selected, onSelect }: { business: DemoBusiness; selected: boolean; onSelect: () => void }) {
  return (
    <button type="button" className={`business-choice-card${selected ? ' is-selected' : ''}`} aria-pressed={selected} onClick={onSelect}>
      <span className="business-choice-icon"><Building2 size={19} /></span>
      <span className="business-choice-copy"><strong>{business.name}</strong><span>{business.industry}</span><small>{business.currency} · Local demo</small></span>
      {selected ? <span className="business-choice-check"><Check size={15} /></span> : <ArrowRight className="business-choice-arrow" size={16} />}
    </button>
  )
}

function Fact({ label, value }: { label: string; value: string }) {
  return <div className="business-fact"><span>{label}</span><strong>{value}</strong></div>
}

function OnboardingFlow({ onCancel, onCreated }: { onCancel: () => void; onCreated: (name: string) => void }) {
  const workspace = useBusinessWorkspace()
  const [step, setStep] = useState<1 | 2>(1)
  const [business, setBusiness] = useState<BusinessDraft>(EMPTY_BUSINESS)
  const [branch, setBranch] = useState<BranchDraft>(EMPTY_BRANCH)
  const [errors, setErrors] = useState<FieldErrors>({})
  const [formError, setFormError] = useState('')
  const [isSubmitting, setIsSubmitting] = useState(false)

  const updateBusinessField = (key: keyof BusinessDraft, value: string) => {
    setBusiness((current) => ({ ...current, [key]: value }))
    setErrors((current) => ({ ...current, [key]: undefined }))
    setFormError('')
  }
  const updateBranchField = (key: keyof BranchDraft, value: string) => {
    setBranch((current) => ({ ...current, [key]: value }))
    setErrors((current) => ({ ...current, [key]: undefined }))
    setFormError('')
  }
  const continueToBranch = () => {
    const nextErrors = validateBusinessDraft(workspace.state, business)
    setErrors(nextErrors)
    if (Object.keys(nextErrors).length === 0) setStep(2)
  }
  const finish = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    if (isSubmitting) return
    const businessErrors = validateBusinessDraft(workspace.state, business)
    const candidate: DemoBusiness = {
      id: 'pending-demo-business', name: business.name.trim(), industry: business.industry as DemoBusiness['industry'],
      currency: business.currency as DemoBusiness['currency'], createdAt: new Date().toISOString(), branches: [],
    }
    const branchErrors = validateBranchDraft(candidate, branch)
    const nextErrors = { ...businessErrors, ...branchErrors }
    setErrors(nextErrors)
    if (Object.keys(nextErrors).length) return
    setIsSubmitting(true)
    setFormError('')
    try {
      await new Promise((resolve) => window.setTimeout(resolve, 180))
      workspace.createBusiness(business, branch)
      onCreated(business.name.trim())
    } catch (error) {
      if (error instanceof WorkspaceInputError) setErrors(error.fieldErrors)
      else setFormError(error instanceof Error ? error.message : 'The demo business could not be created. Try again.')
    } finally {
      setIsSubmitting(false)
    }
  }

  return (
    <div className="business-onboarding-page">
      <button type="button" className="back-link business-onboarding-back" onClick={onCancel}><ArrowLeft size={15} /> Back to business management</button>
      <section className="onboarding-card panel">
        <div className="onboarding-heading">
          <span className="onboarding-mark"><Building2 size={22} /></span>
          <p className="eyebrow">DEMO WORKSPACE SETUP</p>
          <h1>Add a business</h1>
          <p>Create a local sample business and its first branch. This does not create an account or contact a server.</p>
        </div>
        <div className="onboarding-steps" aria-label={`Step ${step} of 2`}>
          <div className={`onboarding-step${step === 1 ? ' current' : ' complete'}`}><span>{step > 1 ? <Check size={14} /> : '1'}</span><div><strong>Business details</strong><small>Name and preferences</small></div></div>
          <span className="onboarding-step-line" />
          <div className={`onboarding-step${step === 2 ? ' current' : ''}`}><span>2</span><div><strong>First branch</strong><small>Starting location</small></div></div>
        </div>
        {step === 1 ? (
          <div className="onboarding-form">
            <TextField id="onboard-business-name" label="Business name" value={business.name} onChange={(value) => updateBusinessField('name', value)} error={errors.name} placeholder="e.g. Northstar Demo Trading" autoComplete="organization" maxLength={80} />
            <div className="form-field-grid">
              <SelectField id="onboard-industry" label="Industry" value={business.industry} onChange={(value) => updateBusinessField('industry', value)} error={errors.industry} placeholder="Choose an industry" options={INDUSTRIES.map((item) => ({ value: item, label: item }))} />
              <SelectField id="onboard-currency" label="Primary currency" value={business.currency} onChange={(value) => updateBusinessField('currency', value)} error={errors.currency} options={SUPPORTED_CURRENCIES.map((item) => ({ value: item, label: `${item} · ${currencyName(item)}` }))} />
            </div>
            {formError && <p className="form-error-summary" role="alert">{formError}</p>}
            <button type="button" className="button-primary onboarding-next" onClick={continueToBranch}>Continue to first branch <ArrowRight size={16} /></button>
          </div>
        ) : (
          <form className="onboarding-form" onSubmit={finish} noValidate>
            <div className="onboarding-context-chip"><Building2 size={14} /><span>Adding under <strong>{business.name.trim()}</strong></span></div>
            <TextField id="onboard-branch-name" label="First branch name" value={branch.name} onChange={(value) => updateBranchField('name', value)} error={errors.name} placeholder="e.g. Central Demo Office" maxLength={60} />
            <div className="form-field-grid">
              <TextField id="onboard-branch-code" label="Branch code" value={branch.code} onChange={(value) => updateBranchField('code', value)} error={errors.code} placeholder="e.g. CENTRAL-01" maxLength={12} hint="2–12 letters, numbers or hyphens" />
              <TextField id="onboard-branch-city" label="City (optional)" value={branch.city} onChange={(value) => updateBranchField('city', value)} error={errors.city} placeholder="e.g. Ibadan" maxLength={50} />
            </div>
            {formError && <p className="form-error-summary" role="alert">{formError}</p>}
            <div className="onboarding-actions">
              <button type="button" className="button-secondary" disabled={isSubmitting} onClick={() => { setStep(1); setErrors({}); setFormError('') }}><ArrowLeft size={15} /> Back</button>
              <button type="submit" className="button-primary" disabled={isSubmitting || workspace.isLoading}>
                {isSubmitting ? <><span className="loading-spinner small" /> Creating demo business…</> : <><Check size={16} /> Create demo business</>}
              </button>
            </div>
          </form>
        )}
        <p className="onboarding-demo-note"><CircleHelp size={14} /> Demo-only: stored in this browser. Authentication and server-side onboarding are not implemented.</p>
      </section>
    </div>
  )
}

function BranchEditor({ business, branchId, initial, onCancel, onSave }: {
  business: DemoBusiness
  branchId?: string
  initial: BranchDraft
  onCancel: () => void
  onSave: (draft: BranchDraft) => void
}) {
  const [draft, setDraft] = useState(initial)
  const [errors, setErrors] = useState<FieldErrors>({})
  const [formError, setFormError] = useState('')
  const save = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    const nextErrors = validateBranchDraft(business, draft, branchId)
    setErrors(nextErrors)
    if (Object.keys(nextErrors).length) return
    try {
      onSave(draft)
    } catch (error) {
      if (error instanceof WorkspaceInputError) setErrors(error.fieldErrors)
      else setFormError(error instanceof Error ? error.message : 'Branch changes could not be saved.')
    }
  }
  return (
    <form className="branch-editor" onSubmit={save} noValidate>
      <div className="branch-editor-heading"><strong>{branchId ? 'Edit branch details' : 'Add a branch'}</strong><button type="button" className="icon-button" aria-label="Close branch form" onClick={onCancel}><X size={16} /></button></div>
      <TextField id="manage-branch-name" label="Branch name" value={draft.name} onChange={(name) => { setDraft((current) => ({ ...current, name })); setErrors((current) => ({ ...current, name: undefined })) }} error={errors.name} maxLength={60} />
      <div className="form-field-grid">
        <TextField id="manage-branch-code" label="Branch code" value={draft.code} onChange={(code) => { setDraft((current) => ({ ...current, code })); setErrors((current) => ({ ...current, code: undefined })) }} error={errors.code} maxLength={12} />
        <TextField id="manage-branch-city" label="City (optional)" value={draft.city} onChange={(city) => { setDraft((current) => ({ ...current, city })); setErrors((current) => ({ ...current, city: undefined })) }} error={errors.city} maxLength={50} />
      </div>
      {formError && <p className="form-error-summary" role="alert">{formError}</p>}
      <div className="branch-editor-actions"><button type="button" className="button-secondary" onClick={onCancel}>Cancel</button><button type="submit" className="button-primary"><Check size={15} /> Save branch</button></div>
    </form>
  )
}

function BusinessEditor({ business, onCancel, onSave }: { business: DemoBusiness; onCancel: () => void; onSave: (draft: BusinessDraft) => void }) {
  const [draft, setDraft] = useState<BusinessDraft>({ name: business.name, industry: business.industry, currency: business.currency })
  const [errors, setErrors] = useState<FieldErrors>({})
  const [formError, setFormError] = useState('')
  const workspace = useBusinessWorkspace()
  const save = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    const nextErrors = validateBusinessDraft(workspace.state, draft, business.id)
    setErrors(nextErrors)
    if (Object.keys(nextErrors).length) return
    try { onSave(draft) } catch (error) {
      if (error instanceof WorkspaceInputError) setErrors(error.fieldErrors)
      else setFormError(error instanceof Error ? error.message : 'Business changes could not be saved.')
    }
  }
  return (
    <form className="business-editor" onSubmit={save} noValidate>
      <TextField id="manage-business-name" label="Business name" value={draft.name} onChange={(name) => { setDraft((current) => ({ ...current, name })); setErrors((current) => ({ ...current, name: undefined })) }} error={errors.name} maxLength={80} />
      <div className="form-field-grid">
        <SelectField id="manage-business-industry" label="Industry" value={draft.industry} onChange={(industry) => { setDraft((current) => ({ ...current, industry })); setErrors((current) => ({ ...current, industry: undefined })) }} error={errors.industry} options={INDUSTRIES.map((item) => ({ value: item, label: item }))} />
        <SelectField id="manage-business-currency" label="Primary currency" value={draft.currency} onChange={(currency) => { setDraft((current) => ({ ...current, currency })); setErrors((current) => ({ ...current, currency: undefined })) }} error={errors.currency} options={SUPPORTED_CURRENCIES.map((item) => ({ value: item, label: `${item} · ${currencyName(item)}` }))} />
      </div>
      {formError && <p className="form-error-summary" role="alert">{formError}</p>}
      <div className="branch-editor-actions"><button type="button" className="button-secondary" onClick={onCancel}>Cancel</button><button type="submit" className="button-primary"><Check size={15} /> Save details</button></div>
    </form>
  )
}

function TextField({ id, label, value, onChange, error, placeholder, hint, maxLength, autoComplete }: {
  id: string; label: string; value: string; onChange: (value: string) => void; error?: string; placeholder?: string; hint?: string; maxLength?: number; autoComplete?: string
}) {
  return (
    <div className={`form-field${error ? ' has-error' : ''}`}>
      <label htmlFor={id}>{label}</label>
      <input id={id} value={value} onChange={(event) => onChange(event.target.value)} placeholder={placeholder} maxLength={maxLength} autoComplete={autoComplete} aria-invalid={Boolean(error)} aria-describedby={error ? `${id}-error` : hint ? `${id}-hint` : undefined} />
      {error ? <span className="field-error" id={`${id}-error`} role="alert">{error}</span> : hint ? <span className="field-hint" id={`${id}-hint`}>{hint}</span> : null}
    </div>
  )
}

function SelectField({ id, label, value, onChange, error, options, placeholder }: {
  id: string; label: string; value: string; onChange: (value: string) => void; error?: string; options: { value: string; label: string }[]; placeholder?: string
}) {
  return (
    <div className={`form-field${error ? ' has-error' : ''}`}>
      <label htmlFor={id}>{label}</label>
      <select id={id} value={value} onChange={(event) => onChange(event.target.value)} aria-invalid={Boolean(error)} aria-describedby={error ? `${id}-error` : undefined}>
        {placeholder && <option value="">{placeholder}</option>}
        {options.map((option) => <option key={option.value} value={option.value}>{option.label}</option>)}
      </select>
      {error && <span className="field-error" id={`${id}-error`} role="alert">{error}</span>}
    </div>
  )
}

function currencyName(currency: string): string {
  return ({ NGN: 'Nigerian naira', USD: 'US dollar', GHS: 'Ghanaian cedi', KES: 'Kenyan shilling' } as Record<string, string>)[currency] ?? currency
}

function formatDemoDate(value: string): string {
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? 'Demo date unavailable' : new Intl.DateTimeFormat('en', { month: 'short', year: 'numeric', timeZone: 'UTC' }).format(date)
}
