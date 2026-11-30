import { describe, expect, it } from 'vitest'
import { businessModules, getBusinessModule, overviewNavigation } from './registry'

describe('business module registry', () => {
  it('contains every requested business area exactly once', () => {
    expect(businessModules.map(({ id }) => id)).toEqual([
      'sales', 'inventory', 'customers', 'finance', 'purchasing', 'employees', 'reports', 'settings',
    ])
    expect(new Set(businessModules.map(({ id }) => id)).size).toBe(businessModules.length)
  })

  it('resolves known modules and safely rejects unknown paths', () => {
    expect(getBusinessModule('inventory')?.label).toBe('Inventory')
    expect(getBusinessModule('not-a-module')).toBeUndefined()
  })

  it('keeps the overview as a separate root destination', () => {
    expect(overviewNavigation.href).toBe('/')
  })
})
