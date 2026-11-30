import { describe, expect, it } from 'vitest'
import { isTheme, THEME_STORAGE_KEY } from './theme'

describe('appearance preferences', () => {
  it('accepts only supported high-contrast theme modes', () => {
    expect(isTheme('light')).toBe(true)
    expect(isTheme('dark')).toBe(true)
    expect(isTheme('system')).toBe(false)
    expect(isTheme(null)).toBe(false)
  })

  it('uses an app-scoped persistence key', () => {
    expect(THEME_STORAGE_KEY).toBe('sultanix-business-theme')
  })
})
