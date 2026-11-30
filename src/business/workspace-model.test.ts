import { describe, expect, it } from 'vitest'
import {
  addBranch,
  createBusiness,
  createDemoWorkspace,
  getActiveScope,
  parseWorkspaceState,
  selectBranch,
  selectBusiness,
  setSelectedBranchStatus,
  updateSelectedBranch,
  validateBranchDraft,
  validateBusinessDraft,
  WorkspaceInputError,
} from './workspace-model'

function ids(...values: string[]) {
  let index = 0
  return () => values[index++] ?? `generated-${index}`
}

describe('demo business and branch workspace model', () => {
  it('switches businesses and automatically selects a branch belonging to the new business', () => {
    const initial = createDemoWorkspace()
    const next = selectBusiness(initial, 'demo-business-services')
    expect(next.activeBusinessId).toBe('demo-business-services')
    expect(next.activeBranchId).toBe('demo-branch-ibadan')
    expect(getActiveScope(next)).toEqual({ businessId: 'demo-business-services', branchId: 'demo-branch-ibadan' })
  })

  it('rejects a branch from another business and preserves the prior selection', () => {
    const initial = createDemoWorkspace()
    expect(() => selectBranch(initial, 'demo-branch-ibadan')).toThrow(/belonging to the selected business/i)
    expect(initial.activeBusinessId).toBe('demo-business-retail')
    expect(initial.activeBranchId).toBe('demo-branch-ikeja')
  })

  it('switches between branches only within the active business', () => {
    const initial = createDemoWorkspace()
    const next = selectBranch(initial, 'demo-branch-vi')
    expect(next.activeBranchId).toBe('demo-branch-vi')
    expect(getActiveScope(next)).toEqual({ businessId: 'demo-business-retail', branchId: 'demo-branch-vi' })
  })

  it('validates required, bounded and unique business names', () => {
    const initial = createDemoWorkspace()
    expect(validateBusinessDraft(initial, { name: ' ', industry: 'Retail & commerce', currency: 'NGN' }).name)
      .toMatch(/business name/i)
    expect(validateBusinessDraft(initial, { name: 'Demo Retail Studio', industry: 'Retail & commerce', currency: 'NGN' }).name)
      .toMatch(/already exists/i)
    expect(validateBusinessDraft(initial, { name: 'A'.repeat(81), industry: 'Retail & commerce', currency: 'NGN' }).name)
      .toMatch(/80 characters/i)
    expect(validateBusinessDraft(initial, { name: 'New Demo Company', industry: 'Retail & commerce', currency: 'NGN' })).toEqual({})
  })

  it('validates branch names, normalized codes and duplicate codes only inside the selected business', () => {
    const initial = createDemoWorkspace()
    const business = initial.businesses[0]!
    expect(validateBranchDraft(business, { name: '', code: '', city: '' })).toMatchObject({
      name: expect.any(String),
      code: expect.any(String),
    })
    expect(validateBranchDraft(business, { name: 'Another location', code: 'ikeja', city: '' }).code)
      .toMatch(/already used/i)
    expect(validateBranchDraft(business, { name: 'Another location', code: 'IBADAN', city: '' })).toEqual({})
  })

  it('creates a business with an initial branch and switches scope atomically', () => {
    const initial = createDemoWorkspace()
    const next = createBusiness(initial,
      { name: 'New Demo Company', industry: 'Other', currency: 'USD' },
      { name: 'Harbour Demo Office', code: 'harbour 1', city: 'Accra' },
      ids('new-business-id', 'new-branch-id'),
    )
    expect(next.businesses).toHaveLength(3)
    expect(next.activeBusinessId).toBe('new-business-id')
    expect(next.activeBranchId).toBe('new-branch-id')
    expect(getActiveScope(next)).toEqual({ businessId: 'new-business-id', branchId: 'new-branch-id' })
    expect(next.businesses[2]?.branches[0]).toMatchObject({
      id: 'new-branch-id', businessId: 'new-business-id', code: 'HARBOUR-1', status: 'active',
    })
  })

  it('does not create a business when onboarding input is invalid', () => {
    expect(() => createBusiness(createDemoWorkspace(),
      { name: 'New Demo Company', industry: 'Other', currency: 'USD' },
      { name: '', code: 'A', city: '' },
      ids('unused-business', 'unused-branch'),
    )).toThrow(WorkspaceInputError)
  })

  it('adds, edits and activates branches only inside the selected business', () => {
    const initial = createDemoWorkspace()
    const added = addBranch(initial, { name: 'New Demo Branch', code: 'NEW-01', city: 'Lagos' }, ids('new-branch'))
    expect(added.businesses[0]?.branches).toHaveLength(3)
    expect(added.businesses[1]?.branches).toHaveLength(2)
    expect(added.businesses[0]?.branches[2]).toMatchObject({ businessId: 'demo-business-retail', code: 'NEW-01' })

    const edited = updateSelectedBranch(added, 'new-branch', { name: 'Updated Demo Branch', code: 'NEW-02', city: 'Ibadan' })
    expect(edited.businesses[0]?.branches[2]).toMatchObject({ name: 'Updated Demo Branch', code: 'NEW-02', city: 'Ibadan' })
    expect(() => updateSelectedBranch(added, 'demo-branch-ibadan', { name: 'Cross scope', code: 'CROSS', city: '' }))
      .toThrow(/selected business/i)
  })

  it('moves selection away from a deactivated branch and protects the last active branch', () => {
    const initial = createDemoWorkspace()
    const next = setSelectedBranchStatus(initial, 'demo-branch-ikeja', 'inactive')
    expect(next.activeBranchId).toBe('demo-branch-vi')
    expect(() => setSelectedBranchStatus(next, 'demo-branch-vi', 'inactive'))
      .toThrow(/at least one active branch/i)
  })

  it('rejects corrupt or cross-business persisted scope instead of activating it', () => {
    const initial = createDemoWorkspace()
    expect(parseWorkspaceState(JSON.stringify(initial))).toMatchObject(initial)
    const tampered = { ...initial, activeBranchId: 'demo-branch-ibadan' }
    expect(parseWorkspaceState(JSON.stringify(tampered))).toBeNull()
    expect(parseWorkspaceState('{not json')).toBeNull()
  })

  it('rejects duplicate business identifiers in persisted state', () => {
    const state = createDemoWorkspace()
    state.businesses[1]!.id = state.businesses[0]!.id
    state.businesses[1]!.branches.forEach((branch) => { branch.businessId = state.businesses[1]!.id })
    expect(parseWorkspaceState(JSON.stringify(state))).toBeNull()
  })

  it('rejects duplicate branch identifiers in persisted state', () => {
    const state = createDemoWorkspace()
    state.businesses[0]!.branches[1]!.id = state.businesses[0]!.branches[0]!.id
    expect(parseWorkspaceState(JSON.stringify(state))).toBeNull()
  })

  it('rejects duplicate business names in persisted state', () => {
    const state = createDemoWorkspace()
    state.businesses[1]!.name = state.businesses[0]!.name
    expect(parseWorkspaceState(JSON.stringify(state))).toBeNull()
  })

  it('rejects duplicate branch codes within a business but permits them across businesses', () => {
    const state = createDemoWorkspace()
    state.businesses[0]!.branches[1]!.code = state.businesses[0]!.branches[0]!.code
    expect(parseWorkspaceState(JSON.stringify(state))).toBeNull()

    const scopedDuplicates = createDemoWorkspace()
    scopedDuplicates.businesses[1]!.branches[0]!.code = scopedDuplicates.businesses[0]!.branches[0]!.code
    expect(parseWorkspaceState(JSON.stringify(scopedDuplicates))).not.toBeNull()
  })

  it('rejects malformed persisted business records', () => {
    const state = createDemoWorkspace()
    ;(state.businesses as unknown[])[0] = { id: 'broken-business' }
    expect(parseWorkspaceState(JSON.stringify(state))).toBeNull()
  })

  it('rejects malformed persisted branch records', () => {
    const state = createDemoWorkspace()
    ;(state.businesses[0]!.branches as unknown[])[0] = { id: 'broken-branch', businessId: state.businesses[0]!.id }
    expect(parseWorkspaceState(JSON.stringify(state))).toBeNull()
  })

  it('rejects persisted branches whose ownership points to another business', () => {
    const state = createDemoWorkspace()
    state.businesses[0]!.branches[0]!.businessId = state.businesses[1]!.id
    expect(parseWorkspaceState(JSON.stringify(state))).toBeNull()
  })

  it('rejects invalid active business and branch combinations', () => {
    const missingBusiness = createDemoWorkspace()
    missingBusiness.activeBusinessId = 'not-a-workspace-business'
    expect(parseWorkspaceState(JSON.stringify(missingBusiness))).toBeNull()

    const otherBusinessBranch = createDemoWorkspace()
    otherBusinessBranch.activeBranchId = 'demo-branch-ibadan'
    expect(parseWorkspaceState(JSON.stringify(otherBusinessBranch))).toBeNull()

    const inactiveBranch = createDemoWorkspace()
    inactiveBranch.businesses[0]!.branches[0]!.status = 'inactive'
    expect(parseWorkspaceState(JSON.stringify(inactiveBranch))).toBeNull()
  })
})
