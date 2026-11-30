import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from 'react'
import {
  addBranch as addSelectedBranch,
  createBusiness as createDemoBusiness,
  createDemoWorkspace,
  DEMO_WORKSPACE_STORAGE_KEY,
  getActiveBranch,
  getActiveBusiness,
  parseWorkspaceState,
  selectBranch,
  selectBusiness,
  setSelectedBranchStatus,
  updateSelectedBranch,
  updateSelectedBusiness,
  type BranchDraft,
  type BranchStatus,
  type BusinessDraft,
  type DemoBranch,
  type DemoBusiness,
  type WorkspaceState,
} from './workspace-model'

interface BusinessWorkspaceValue {
  state: WorkspaceState
  activeBusiness: DemoBusiness | undefined
  activeBranch: DemoBranch | undefined
  isLoading: boolean
  storageNotice: string | null
  selectBusiness: (businessId: string) => void
  selectBranch: (branchId: string) => void
  createBusiness: (business: BusinessDraft, firstBranch: BranchDraft) => DemoBusiness
  updateBusiness: (business: BusinessDraft) => void
  addBranch: (branch: BranchDraft) => DemoBranch
  updateBranch: (branchId: string, branch: BranchDraft) => void
  setBranchStatus: (branchId: string, status: BranchStatus) => void
}

const BusinessWorkspaceContext = createContext<BusinessWorkspaceValue | null>(null)

export function BusinessWorkspaceProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<WorkspaceState>(createDemoWorkspace)
  const [isLoading, setIsLoading] = useState(true)
  const [storageNotice, setStorageNotice] = useState<string | null>(null)
  const stateRef = useRef(state)

  useEffect(() => {
    try {
      const stored = window.localStorage.getItem(DEMO_WORKSPACE_STORAGE_KEY)
      if (stored) {
        const parsed = parseWorkspaceState(stored)
        if (!parsed) {
          setStorageNotice('Saved demo workspace data could not be read. The sample workspace is shown instead.')
        } else {
          stateRef.current = parsed
          setState(parsed)
        }
      }
    } catch {
      setStorageNotice('Local storage is unavailable. Demo changes will last only for this browser session.')
    } finally {
      setIsLoading(false)
    }
  }, [])

  const commit = useCallback((next: WorkspaceState) => {
    stateRef.current = next
    setState(next)
    try {
      window.localStorage.setItem(DEMO_WORKSPACE_STORAGE_KEY, JSON.stringify(next))
      setStorageNotice(null)
    } catch {
      setStorageNotice('Changes are active in memory, but could not be saved in this browser.')
    }
  }, [])

  const run = useCallback((action: (current: WorkspaceState) => WorkspaceState) => {
    commit(action(stateRef.current))
  }, [commit])

  const value: BusinessWorkspaceValue = {
    state,
    activeBusiness: getActiveBusiness(state),
    activeBranch: getActiveBranch(state),
    isLoading,
    storageNotice,
    selectBusiness: (businessId) => run((current) => selectBusiness(current, businessId)),
    selectBranch: (branchId) => run((current) => selectBranch(current, branchId)),
    createBusiness: (business, firstBranch) => {
      const next = createDemoBusiness(stateRef.current, business, firstBranch)
      const created = getActiveBusiness(next)
      if (!created) throw new Error('The demo business could not be selected.')
      commit(next)
      return created
    },
    updateBusiness: (business) => run((current) => updateSelectedBusiness(current, business)),
    addBranch: (branch) => {
      const next = addSelectedBranch(stateRef.current, branch)
      const created = getActiveBusiness(next)?.branches.find((item) => item.id === next.activeBranchId)
      if (!created) throw new Error('The demo branch could not be selected.')
      commit(next)
      return created
    },
    updateBranch: (branchId, branch) => run((current) => updateSelectedBranch(current, branchId, branch)),
    setBranchStatus: (branchId, status) => run((current) => setSelectedBranchStatus(current, branchId, status)),
  }

  return <BusinessWorkspaceContext.Provider value={value}>{children}</BusinessWorkspaceContext.Provider>
}

export function useBusinessWorkspace(): BusinessWorkspaceValue {
  const context = useContext(BusinessWorkspaceContext)
  if (!context) throw new Error('useBusinessWorkspace must be used inside BusinessWorkspaceProvider.')
  return context
}
