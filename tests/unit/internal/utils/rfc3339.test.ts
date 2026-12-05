/**
 * RFC 3339 date-time parsing against the shared parity vectors: the one date form every SDK
 * accepts and the server checks.
 */

import { describe, it, expect } from 'vitest';
import { parseRfc3339Ms, RFC3339_RULE } from '../../../../src/internal/utils/rfc3339.js';
import { parityVectors } from '../../../fixtures/parity-vectors.js';

describe('parseRfc3339Ms', () => {
  it('reads every accepted vector to the instant it means', () => {
    for (const { text, ms } of parityVectors.dates.accepted) {
      expect(parseRfc3339Ms(text), text).toBe(ms);
    }
  });

  it('refuses every rejected vector', () => {
    for (const text of parityVectors.dates.rejected) {
      expect(parseRfc3339Ms(text), JSON.stringify(text)).toBeUndefined();
    }
  });

  it('refuses the forms new Date() would accept but RFC 3339 does not', () => {
    for (const text of ['2030-01-01', '2030-01-01T10:20Z', '2030-01-01T10:20:30']) {
      expect(Number.isNaN(new Date(text).getTime()), text).toBe(false);
      expect(parseRfc3339Ms(text), text).toBeUndefined();
    }
  });

  it('never trims: leading or trailing whitespace is refused, as on the server', () => {
    for (const text of [' 2030-01-01T10:20:30Z', '2030-01-01T10:20:30Z ', '\t2030-01-01T10:20:30Z', '2030-01-01T10:20:30Z\n']) {
      expect(parseRfc3339Ms(text), JSON.stringify(text)).toBeUndefined();
    }
  });

  it('shares its rule sentence with the fixture', () => {
    expect(RFC3339_RULE).toBe(parityVectors.dates.rule);
  });
});
