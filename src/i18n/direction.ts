export type TextDirection = 'ltr' | 'rtl'

/** Direction helper for the planned Arabic locale; the initial UI remains English-first. */
export function directionForLocale(locale: string): TextDirection {
  return /^\s*(ar|fa|he|ur)(-|$)/i.test(locale) ? 'rtl' : 'ltr'
}
