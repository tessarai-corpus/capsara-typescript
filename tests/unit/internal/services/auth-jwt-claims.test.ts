/**
 * The JWT issuer/audience check against the shared parity vectors.
 * A mismatch is reported through the logger and never fails the call; a malformed token never throws.
 * @file tests/unit/internal/services/auth-jwt-claims.test.ts
 */

import { describe, it, expect, vi } from 'vitest';
import { AuthService } from '../../../../src/internal/services/auth-service.js';
import { CapsaraClient } from '../../../../src/client/capsara-client.js';
import { parityVectors, type JwtCase } from '../../../fixtures/parity-vectors.js';

const { post } = vi.hoisted(() => ({ post: vi.fn() }));

vi.mock('../../../../src/internal/http-factory.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../../../src/internal/http-factory.js')>();
  return {
    ...actual,
    createHttpClient: () => ({
      post,
      get: vi.fn(),
      interceptors: { request: { use: vi.fn() }, response: { use: vi.fn() } },
    }),
  };
});

const baseUrl = 'https://api.test.local';
const { expectedIssuer, expectedAudience, cases } = parityVectors.jwt;

function encode(part: unknown): string {
  return Buffer.from(JSON.stringify(part)).toString('base64url');
}

function jwt(payload: unknown): string {
  return `${encode({ alg: 'none', typ: 'JWT' })}.${encode(payload)}.sig`;
}

/** The payload segment as JSON text; raw fields are spliced in verbatim so parsers cannot mangle them. */
function payloadText(c: JwtCase): string {
  if ('payload' in c) return JSON.stringify(c.payload);
  const members: string[] = [];
  if (c.expRaw !== undefined) members.push(`"exp":${c.expRaw}`);
  else if (!c.exp) members.push(`"exp":${Math.floor(Date.now() / 1000) + 3600}`);
  else if (!c.exp.omit) members.push(`"exp":${JSON.stringify(c.exp.value ?? null)}`);
  if (c.issRaw !== undefined) members.push(`"iss":${c.issRaw}`);
  else if ('iss' in c) members.push(`"iss":${JSON.stringify(c.iss)}`);
  if (c.audRaw !== undefined) members.push(`"aud":${c.audRaw}`);
  else if ('aud' in c) members.push(`"aud":${JSON.stringify(c.aud)}`);
  return `{${members.join(',')}}`;
}

function tokenFor(c: JwtCase): string {
  const payload = Buffer.from(payloadText(c), 'utf-8').toString('base64url');
  return `${encode({ alg: 'none', typ: 'JWT' })}.${payload}.${c.signature ?? 'sig'}`;
}

function tokenWith(iss: string, aud: string): string {
  return jwt({ exp: Math.floor(Date.now() / 1000) + 3600, iss, aud });
}

/** Whether the case carries the standard one-hour expiry, so the token must not read as expired. */
function hasStandardExpiry(c: JwtCase): boolean {
  return !('payload' in c) && !c.exp && c.expRaw === undefined;
}

/** The expiry the service holds, in milliseconds, or null when the token has none. */
function expiryOf(auth: AuthService): number | null {
  return (auth as unknown as { tokenExpiresAt: number | null }).tokenExpiresAt;
}

const party = { id: 'party_1', email: 'p@example.com', name: 'P', kind: 'user' };

function serviceLoggingTo(messages: string[], options: { expectedIssuer?: string } = {}): AuthService {
  return new AuthService(baseUrl, { ...options, logger: (m) => messages.push(m) });
}

describe('JWT issuer/audience check', () => {
  it('uses the shared expected values by default', () => {
    expect(expectedIssuer).toBe('capsara.api');
    expect(expectedAudience).toBe('capsara.api:app');
  });

  for (const c of cases) {
    it(`setToken, jwt: ${c.name}`, () => {
      const messages: string[] = [];
      const auth = serviceLoggingTo(messages);

      auth.setToken(tokenFor(c));

      expect(messages).toEqual(c.messages);
      expect(auth.isAuthenticated()).toBe(true);
      if (hasStandardExpiry(c)) expect(auth.isTokenExpired()).toBe(false);
      if (c.expectedExpiresAtMs !== undefined) expect(expiryOf(auth)).toBe(c.expectedExpiresAtMs);
    });

    it(`setTokens, jwt: ${c.name}`, () => {
      const messages: string[] = [];
      const auth = serviceLoggingTo(messages);

      auth.setTokens(tokenFor(c), 'refresh-1');

      expect(messages).toEqual(c.messages);
      expect(auth.isAuthenticated()).toBe(true);
      expect(auth.canRefresh()).toBe(true);
      if (hasStandardExpiry(c)) expect(auth.isTokenExpired()).toBe(false);
      if (c.expectedExpiresAtMs !== undefined) expect(expiryOf(auth)).toBe(c.expectedExpiresAtMs);
    });

    it(`login with expiresIn, jwt: ${c.name}`, async () => {
      const messages: string[] = [];
      const auth = serviceLoggingTo(messages);
      const token = tokenFor(c);
      post.mockResolvedValueOnce({ data: { party, accessToken: token, refreshToken: 'refresh-1', expiresIn: 900 } });

      await auth.login({ partyId: 'party_1', password: 'pw' });

      expect(messages).toEqual(c.messages);
      expect(auth.getToken()).toBe(token);
      expect(auth.isTokenExpired()).toBe(false);
    });

    it(`refresh with expiresIn, jwt: ${c.name}`, async () => {
      const messages: string[] = [];
      const auth = serviceLoggingTo(messages);
      auth.setTokens(tokenWith(expectedIssuer, expectedAudience), 'refresh-1');
      const token = tokenFor(c);
      post.mockResolvedValueOnce({ data: { accessToken: token, refreshToken: 'refresh-2', expiresIn: 900 } });

      await expect(auth.refresh()).resolves.toBe(true);

      expect(messages).toEqual(c.messages);
      expect(auth.getToken()).toBe(token);
      expect(auth.isTokenExpired()).toBe(false);
    });
  }

  it('compares against the configured issuer', () => {
    const messages: string[] = [];
    const auth = serviceLoggingTo(messages, { expectedIssuer: 'custom' });

    auth.setToken(tokenWith(expectedIssuer, expectedAudience));

    expect(messages).toEqual(["JWT issuer mismatch: expected 'custom', got 'capsara.api'"]);
    expect(auth.isAuthenticated()).toBe(true);
  });

  it('reaches the client logger through the accessToken option', () => {
    const messages: string[] = [];
    const client = new CapsaraClient(baseUrl, {
      accessToken: tokenWith(expectedIssuer, expectedAudience),
      expectedAudience: 'custom:aud',
      logger: (m) => messages.push(m),
    });

    expect(messages).toEqual(["JWT audience mismatch: expected 'custom:aud', got 'capsara.api:app'"]);
    expect(client.isAuthenticated()).toBe(true);
  });

  it('stays silent with no logger configured', () => {
    const auth = new AuthService(baseUrl);

    expect(() => auth.setToken(tokenWith('other', 'other'))).not.toThrow();
    expect(auth.isAuthenticated()).toBe(true);
  });
});
