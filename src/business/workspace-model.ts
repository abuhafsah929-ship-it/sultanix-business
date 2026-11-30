export const DEMO_WORKSPACE_STORAGE_KEY = 'sultanix-business-demo-workspace-v1'
export const SUPPORTED_CURRENCIES = ['NGN', 'USD', 'GHS', 'KES'] as const
export const INDUSTRIES = [
  'Retail & commerce',
  'Food & hospitality',
  'Professional services',
  'Wholesale & distribution',
  'Other',
] as const

export type CurrencyCode = typeof SUPPORTED_CURRENCIES[number]
export type Industry = typeof INDUSTRIES[number]
export type BranchStatus = 'active' | 'inactive'

export interface DemoBranch {
  id: string
  businessId: string
  name: string
  code: string
  city: string
  status: BranchStatus
  createdAt: string
}

export interface DemoBusiness {
  id: string
  name: string
  industry: Industry
  currency: CurrencyCode
  createdAt: string
  branches: DemoBranch[]
}

/** Client-side demo data only. These records do not represent a signed-in user or server account. */
export interface WorkspaceState {
  businesses: DemoBusiness[]
  activeBusinessId: string
  activeBranchId: string
}

export interface BusinessDraft {
  name: string
  industry: string
  currency: string
}

export interface BranchDraft {
  name: string
  code: string
  city: string
}

export type FieldErrors = Partial<Record<'name' | 'industry' | 'currency' | 'code' | 'city', string>>
export type IdFactory = () => string

const DEMO_CREATED_AT = '2026-11-30T12:00:00.000Z'

export function createDemoWorkspace(): WorkspaceState {
  const firstBusiness: DemoBusiness = {
    id: 'demo-business-retail',
    name: 'Demo Retail Studio',
    industry: 'Retail & commerce',
    currency: 'NGN',
    createdAt: DEMO_CREATED_AT,
    branches: [
      { id: 'demo-branch-ikeja', businessId: 'demo-business-retail', name: 'Ikeja Demo Hub', code: 'IKEJA', city: 'Lagos', status: 'active', createdAt: DEMO_CREATED_AT },
      { id: 'demo-branch-vi', businessId: 'demo-business-retail', name: 'VI Demo Studio', code: 'VI-01', city: 'Lagos', status: 'active', createdAt: DEMO_CREATED_AT },
    ],
  }
  const secondBusiness: DemoBusiness = {
    id: 'demo-business-services',
    name: 'Demo Services Group',
    industry: 'Professional services',
    currency: 'NGN',
    createdAt: DEMO_CREATED_AT,
    branches: [
      { id: 'demo-branch-ibadan', businessId: 'demo-business-services', name: 'Ibadan Demo Office', code: 'IBADAN', city: 'Ibadan', status: 'active', createdAt: DEMO_CREATED_AT },
      { id: 'demo-branch-abuja', businessId: 'demo-business-services', name: 'Abuja Demo Office', code: 'ABUJA', city: 'Abuja', status: 'active', createdAt: DEMO_CREATED_AT },
    ],
  }
  return {
    businesses: [firstBusiness, secondBusiness],
    activeBusinessId: firstBusiness.id,
    activeBranchId: firstBusiness.branches[0]!.id,
  }
}

export function getActiveBusiness(state: WorkspaceState): DemoBusiness | undefined {
  return state.businesses.find((business) => business.id === state.activeBusinessId)
}

export function getActiveBranch(state: WorkspaceState): DemoBranch | undefined {
  return getActiveBusiness(state)?.branches.find(
    (branch) => branch.id === state.activeBranchId && branch.status === 'active',
  )
}

/** Returns only a scope whose branch is a member of the currently selected business. */
export function getActiveScope(state: WorkspaceState): { businessId: string; branchId: string } | null {
  const business = getActiveBusiness(state)
  const branch = getActiveBranch(state)
  return business && branch && branch.businessId === business.id
    ? { businessId: business.id, branchId: branch.id }
    : null
}

export function validateBusinessDraft(
  state: WorkspaceState,
  draft: BusinessDraft,
  exceptBusinessId?: string,
): FieldErrors {
  const errors: FieldErrors = {}
  const name = draft.name.trim()
  if (!name) errors.name = 'Enter a business name.'
  else if (name.length < 2) errors.name = 'Use at least 2 characters.'
  else if (name.length > 80) errors.name = 'Use 80 characters or fewer.'
  else if (state.businesses.some((business) =>
    business.id !== exceptBusinessId && business.name.localeCompare(name, undefined, { sensitivity: 'accent' }) === 0,
  )) errors.name = 'A business with this name already exists in this demo workspace.'

  if (!INDUSTRIES.includes(draft.industry as Industry)) errors.industry = 'Choose an industry.'
  if (!SUPPORTED_CURRENCIES.includes(draft.currency as CurrencyCode)) errors.currency = 'Choose a supported currency.'
  return errors
}

export function validateBranchDraft(
  business: DemoBusiness,
  draft: BranchDraft,
  exceptBranchId?: string,
): FieldErrors {
  const errors: FieldErrors = {}
  const name = draft.name.trim()
  const code = normalizeBranchCode(draft.code)
  const city = draft.city.trim()
  if (!name) errors.name = 'Enter a branch name.'
  else if (name.length < 2) errors.name = 'Use at least 2 characters.'
  else if (name.length > 60) errors.name = 'Use 60 characters or fewer.'
  if (!code) errors.code = 'Enter a branch code.'
  else if (!/^[A-Z0-9][A-Z0-9-]{1,11}$/.test(code)) errors.code = 'Use 2–12 letters, numbers or hyphens.'
  else if (business.branches.some((branch) =>
    branch.id !== exceptBranchId && branch.code.toUpperCase() === code,
  )) errors.code = 'This code is already used by a branch in this business.'
  if (city.length > 50) errors.city = 'Use 50 characters or fewer.'
  return errors
}

export function normalizeBranchCode(value: string): string {
  return value.trim().toUpperCase().replace(/\s+/g, '-')
}

export function selectBusiness(state: WorkspaceState, businessId: string): WorkspaceState {
  const business = state.businesses.find((candidate) => candidate.id === businessId)
  if (!business) throw new Error('That business is not in this demo workspace.')
  const firstActiveBranch = business.branches.find((branch) => branch.status === 'active')
  return {
    ...state,
    activeBusinessId: business.id,
    activeBranchId: firstActiveBranch?.id ?? '',
  }
}

export function selectBranch(state: WorkspaceState, branchId: string): WorkspaceState {
  const business = getActiveBusiness(state)
  const branch = business?.branches.find((candidate) => candidate.id === branchId)
  if (!business || !branch || branch.businessId !== business.id || branch.status !== 'active') {
    throw new Error('Choose an active branch belonging to the selected business.')
  }
  return { ...state, activeBranchId: branch.id }
}

export function createBusiness(
  state: WorkspaceState,
  businessDraft: BusinessDraft,
  firstBranchDraft: BranchDraft,
  idFactory: IdFactory = createLocalId,
): WorkspaceState {
  const businessErrors = validateBusinessDraft(state, businessDraft)
  if (Object.keys(businessErrors).length) throw new WorkspaceInputError(businessErrors)

  const branchCandidate: DemoBusiness = {
    id: '',
    name: businessDraft.name.trim(),
    industry: businessDraft.industry as Industry,
    currency: businessDraft.currency as CurrencyCode,
    createdAt: new Date().toISOString(),
    branches: [],
  }
  const branchErrors = validateBranchDraft(branchCandidate, firstBranchDraft)
  if (Object.keys(branchErrors).length) throw new WorkspaceInputError(branchErrors)

  const businessId = idFactory()
  const branchId = idFactory()
  const branch: DemoBranch = {
    id: branchId,
    businessId,
    name: firstBranchDraft.name.trim(),
    code: normalizeBranchCode(firstBranchDraft.code),
    city: firstBranchDraft.city.trim(),
    status: 'active',
    createdAt: new Date().toISOString(),
  }
  const business: DemoBusiness = { ...branchCandidate, id: businessId, branches: [branch] }
  return {
    businesses: [...state.businesses, business],
    activeBusinessId: business.id,
    activeBranchId: branch.id,
  }
}

export function updateSelectedBusiness(state: WorkspaceState, draft: BusinessDraft): WorkspaceState {
  const selected = getActiveBusiness(state)
  if (!selected) throw new Error('Select a business before editing its details.')
  const errors = validateBusinessDraft(state, draft, selected.id)
  if (Object.keys(errors).length) throw new WorkspaceInputError(errors)
  return {
    ...state,
    businesses: state.businesses.map((business) => business.id === selected.id
      ? { ...business, name: draft.name.trim(), industry: draft.industry as Industry, currency: draft.currency as CurrencyCode }
      : business),
  }
}

export function addBranch(
  state: WorkspaceState,
  draft: BranchDraft,
  idFactory: IdFactory = createLocalId,
): WorkspaceState {
  const business = getActiveBusiness(state)
  if (!business) throw new Error('Select a business before adding a branch.')
  const errors = validateBranchDraft(business, draft)
  if (Object.keys(errors).length) throw new WorkspaceInputError(errors)
  const branch: DemoBranch = {
    id: idFactory(),
    businessId: business.id,
    name: draft.name.trim(),
    code: normalizeBranchCode(draft.code),
    city: draft.city.trim(),
    status: 'active',
    createdAt: new Date().toISOString(),
  }
  return {
    ...state,
    activeBranchId: branch.id,
    businesses: state.businesses.map((candidate) => candidate.id === business.id
      ? { ...candidate, branches: [...candidate.branches, branch] }
      : candidate),
  }
}

export function updateSelectedBranch(
  state: WorkspaceState,
  branchId: string,
  draft: BranchDraft,
): WorkspaceState {
  const business = getActiveBusiness(state)
  const branch = business?.branches.find((candidate) => candidate.id === branchId)
  if (!business || !branch || branch.businessId !== business.id) {
    throw new Error('Branches can only be edited inside the selected business.')
  }
  const errors = validateBranchDraft(business, draft, branch.id)
  if (Object.keys(errors).length) throw new WorkspaceInputError(errors)
  return {
    ...state,
    businesses: state.businesses.map((candidate) => candidate.id === business.id
      ? { ...candidate, branches: candidate.branches.map((item) => item.id === branch.id
        ? { ...item, name: draft.name.trim(), code: normalizeBranchCode(draft.code), city: draft.city.trim() }
        : item) }
      : candidate),
  }
}

export function setSelectedBranchStatus(
  state: WorkspaceState,
  branchId: string,
  status: BranchStatus,
): WorkspaceState {
  const business = getActiveBusiness(state)
  const branch = business?.branches.find((candidate) => candidate.id === branchId)
  if (!business || !branch || branch.businessId !== business.id) {
    throw new Error('Branches can only be managed inside the selected business.')
  }
  if (branch.status === status) return state
  const remainingActive = business.branches.filter((item) => item.id !== branch.id && item.status === 'active')
  if (status === 'inactive' && remainingActive.length === 0) {
    throw new Error('Keep at least one active branch in each business.')
  }
  const nextBusiness = {
    ...business,
    branches: business.branches.map((item) => item.id === branch.id ? { ...item, status } : item),
  }
  const nextActiveBranchId = state.activeBranchId === branch.id && status === 'inactive'
    ? remainingActive[0]!.id
    : state.activeBranchId
  return {
    ...state,
    activeBranchId: nextActiveBranchId,
    businesses: state.businesses.map((candidate) => candidate.id === business.id ? nextBusiness : candidate),
  }
}

/** Validates localStorage data before it becomes active UI state. */
export function parseWorkspaceState(raw: string): WorkspaceState | null {
  try {
    const input: unknown = JSON.parse(raw)
    if (!input || typeof input !== 'object') return null
    const candidate = input as Partial<WorkspaceState>
    if (!Array.isArray(candidate.businesses) || typeof candidate.activeBusinessId !== 'string' || typeof candidate.activeBranchId !== 'string') return null

    const businesses = candidate.businesses as DemoBusiness[]
    const businessIds = new Set<string>()
    const branchIds = new Set<string>()
    const businessNames = new Set<string>()
    for (const business of businesses) {
      if (!business || typeof business.id !== 'string' || !business.id.trim() || businessIds.has(business.id)
        || typeof business.name !== 'string' || typeof business.industry !== 'string'
        || typeof business.currency !== 'string' || typeof business.createdAt !== 'string'
        || Number.isNaN(Date.parse(business.createdAt)) || !Array.isArray(business.branches)) return null
      const errors = validateBusinessDraft({ businesses: [], activeBusinessId: '', activeBranchId: '' }, {
        name: business.name, industry: business.industry, currency: business.currency,
      })
      if (Object.keys(errors).length) return null
      const normalizedName = business.name.trim().toLocaleLowerCase('en')
      if (businessNames.has(normalizedName)) return null
      businessNames.add(normalizedName)
      businessIds.add(business.id)

      const branchCodes = new Set<string>()
      for (const branch of business.branches) {
        if (!branch || typeof branch.id !== 'string' || !branch.id.trim() || branchIds.has(branch.id)
          || branch.businessId !== business.id || typeof branch.name !== 'string'
          || typeof branch.code !== 'string' || typeof branch.city !== 'string'
          || !['active', 'inactive'].includes(branch.status) || typeof branch.createdAt !== 'string'
          || Number.isNaN(Date.parse(branch.createdAt))) return null
        const code = normalizeBranchCode(branch.code)
        if (branch.code !== code || Object.keys(validateBranchDraft({ ...business, branches: [] }, {
          name: branch.name, code: branch.code, city: branch.city,
        })).length) return null
        if (branchCodes.has(code)) return null
        branchCodes.add(code)
        branchIds.add(branch.id)
      }
    }

    const state = candidate as WorkspaceState
    if (businesses.length === 0) return state.activeBusinessId === '' && state.activeBranchId === '' ? state : null
    const activeBusiness = businesses.find((business) => business.id === state.activeBusinessId)
    if (!activeBusiness) return null
    const selectedBranch = activeBusiness.branches.find((branch) => branch.id === state.activeBranchId && branch.status === 'active')
    if (state.activeBranchId && !selectedBranch) return null
    if (!state.activeBranchId && activeBusiness.branches.some((branch) => branch.status === 'active')) return null
    return state
  } catch {
    return null
  }
}

export class WorkspaceInputError extends Error {
  constructor(readonly fieldErrors: FieldErrors) {
    super('Please review the highlighted fields.')
    this.name = 'WorkspaceInputError'
  }
}

function createLocalId(): string {
  if (typeof globalThis.crypto?.randomUUID !== 'function') {
    throw new Error('This browser cannot create a local demo record ID.')
  }
  return `demo-${globalThis.crypto.randomUUID()}`
}
