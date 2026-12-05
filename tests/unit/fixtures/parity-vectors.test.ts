/**
 * Loads the shared parity vectors.
 * @file tests/unit/fixtures/parity-vectors.test.ts
 */

import { describe, it, expect } from 'vitest';
import { parityVectors } from '../../fixtures/parity-vectors.js';

describe('parity vectors', () => {
  it('loads the shared parity vectors', () => {
    expect(parityVectors.version).toBe(1);
    expect(parityVectors.defaults.retry.maxRetries).toBe(3);
  });
});
