import { describe, expect, it } from 'vitest'
import { formatCompactNumber, formatCurrency } from './format'

describe('locale-aware display formatting', () => {
  it('formats the demo currency with the supplied ISO currency code', () => {
    expect(formatCurrency(48290, 'NGN', 'en-NG')).toContain('48,290')
    expect(formatCurrency(48290, 'USD', 'en-US')).toContain('48,290')
  })

  it('formats compact values without changing their underlying numbers', () => {
    expect(formatCompactNumber(12400, 'en')).toBe('12.4K')
  })
})
