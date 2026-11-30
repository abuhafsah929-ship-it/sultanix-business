import { describe, expect, it } from 'vitest'
import { directionForLocale } from './direction'

describe('locale text direction', () => {
  it('keeps English locales left-to-right', () => {
    expect(directionForLocale('en')).toBe('ltr')
    expect(directionForLocale('en-NG')).toBe('ltr')
  })

  it('marks Arabic and other right-to-left locales correctly', () => {
    expect(directionForLocale('ar')).toBe('rtl')
    expect(directionForLocale('ar-SA')).toBe('rtl')
    expect(directionForLocale('ur-PK')).toBe('rtl')
  })
})
