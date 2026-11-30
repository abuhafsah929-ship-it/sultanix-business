import { describe, expect, it, vi } from 'vitest'
import { getBetterAuth, parseBetterAuthEnvironment } from './config'

const syntheticEnvironment = {
  BETTER_AUTH_DATABASE_URL: 'postgresql://synthetic_auth_login:NOT_A_CREDENTIAL@localhost:5432/synthetic_auth_db',
  BETTER_AUTH_SECRET: 'synthetic-only-test-secret-at-least-32-bytes-long',
  BETTER_AUTH_URL: 'https://app.example.test',
  BETTER_AUTH_TRUSTED_ORIGINS: 'https://app.example.test',
}

describe('Better Auth configuration boundary', () => {
  it('accepts explicit HTTPS origins and an independent sufficiently long secret', () => {
    expect(parseBetterAuthEnvironment(syntheticEnvironment, 'production')).toEqual({
      databaseUrl: syntheticEnvironment.BETTER_AUTH_DATABASE_URL,
      secret: syntheticEnvironment.BETTER_AUTH_SECRET,
      baseURL: 'https://app.example.test',
      trustedOrigins: ['https://app.example.test'],
    })
  })

  it('requires an auth database role and secret independent from tenant credentials', () => {
    expect(() => parseBetterAuthEnvironment({
      ...syntheticEnvironment,
      DATABASE_URL: 'postgresql://synthetic_auth_login:tenant-only@localhost:5432/synthetic_tenant_db',
    })).toThrow(/distinct database role/i)
    expect(() => parseBetterAuthEnvironment({
      ...syntheticEnvironment,
      SULTANIX_CONTEXT_SIGNING_KEY: syntheticEnvironment.BETTER_AUTH_SECRET,
    })).toThrow(/independent/i)
  })

  it('rejects wildcard patterns in the base URL and every trusted-origin entry', () => {
    for (const origin of [
      'https://*.example.test',
      'https://sub.*.example.test',
      'https://example.test?',
      'ht*ps://example.test',
      'https://%2A.example.test',
      'https://%2a.example.test',
    ]) {
      expect(() => parseBetterAuthEnvironment({
        ...syntheticEnvironment,
        BETTER_AUTH_URL: origin,
        BETTER_AUTH_TRUSTED_ORIGINS: origin,
      }, 'production')).toThrow(/wildcard|exact origin|canonical hostname/i)
      expect(() => parseBetterAuthEnvironment({
        ...syntheticEnvironment,
        BETTER_AUTH_TRUSTED_ORIGINS: `${syntheticEnvironment.BETTER_AUTH_URL},${origin}`,
      }, 'production')).toThrow(/wildcard|exact origin|canonical hostname/i)
    }
  })

  it('rejects malformed, ambiguous, and unsupported origins', () => {
    for (const origin of [
      'https:/app.example.test',
      'https:\\\\app.example.test',
      'https://user@app.example.test',
      'https://app.example.test/path',
      'https://app.example.test?query=1',
      'ftp://app.example.test',
      'http://2130706433:3000',
      'http://localhost.:3000',
      'https://app.example.test:',
      'https://app_name.example.test',
      'https://app.example.test:99999',
      'https://app.example.test%2f.evil.test',
      'https://%252A.example.test',
    ]) {
      expect(() => parseBetterAuthEnvironment({
        ...syntheticEnvironment,
        BETTER_AUTH_URL: origin,
        BETTER_AUTH_TRUSTED_ORIGINS: origin,
      }, 'production')).toThrow()
    }
  })

  it('accepts loopback HTTP only for local development', () => {
    const local = {
      ...syntheticEnvironment,
      BETTER_AUTH_URL: 'http://localhost:3000',
      BETTER_AUTH_TRUSTED_ORIGINS: 'http://localhost:3000',
    }
    expect(parseBetterAuthEnvironment(local, 'development').baseURL).toBe('http://localhost:3000')
    expect(parseBetterAuthEnvironment(local, 'test').baseURL).toBe('http://localhost:3000')
    expect(() => parseBetterAuthEnvironment(local, 'production')).toThrow(/HTTPS origin/i)
    expect(() => parseBetterAuthEnvironment(local, 'staging')).toThrow(/HTTPS origin/i)
  })

  it('fails closed when required configuration is missing or malformed', () => {
    expect(() => parseBetterAuthEnvironment({}, 'production')).toThrow(/BETTER_AUTH_DATABASE_URL is required/)
    expect(() => parseBetterAuthEnvironment({
      ...syntheticEnvironment,
      BETTER_AUTH_SECRET: 'short',
    }, 'production')).toThrow(/at least 32 bytes/i)
    expect(() => parseBetterAuthEnvironment({
      ...syntheticEnvironment,
      BETTER_AUTH_TRUSTED_ORIGINS: '*',
    }, 'production')).toThrow()
    expect(() => parseBetterAuthEnvironment({
      ...syntheticEnvironment,
      BETTER_AUTH_URL: 'https://app.example.test/path',
    }, 'production')).toThrow(/explicit HTTP\(S\) origin/i)
    expect(() => parseBetterAuthEnvironment({
      ...syntheticEnvironment,
      BETTER_AUTH_TRUSTED_ORIGINS: 'https://other.example.test',
    }, 'production')).toThrow(/must also appear/i)
  })

  it('does not construct an auth instance or connect unless required server configuration exists', () => {
    vi.stubEnv('BETTER_AUTH_DATABASE_URL', '')
    vi.stubEnv('BETTER_AUTH_SECRET', '')
    vi.stubEnv('BETTER_AUTH_URL', '')
    vi.stubEnv('BETTER_AUTH_TRUSTED_ORIGINS', '')
    expect(() => getBetterAuth()).toThrow(/BETTER_AUTH_DATABASE_URL is required/)
    vi.unstubAllEnvs()
  })
})
