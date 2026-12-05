/**
 * Shared CAPSARA-PQ1 test key bundles. Generating a bundle takes a few milliseconds, so each
 * test file makes its own on first use; none is registered with any environment.
 * @file tests/fixtures/key-bundles.ts
 */

import { generateKeyBundleSync, type GeneratedKeyBundle } from '../../src/internal/crypto/key-generator.js';
import type { PartyKey, SystemLimits } from '../../src/types/index.js';

const pool: GeneratedKeyBundle[] = [];

/** Returns a distinct key bundle for each index, the same one every time within a test file. */
export function testKeyBundle(index = 0): GeneratedKeyBundle {
  while (pool.length <= index) {
    pool.push(generateKeyBundleSync());
  }
  return pool[index]!;
}

/** The party key record the key service returns for a party that holds testKeyBundle(index). */
export function testPartyKey(id: string, index: number, isDelegate?: string[]): PartyKey {
  const bundle = testKeyBundle(index);
  return {
    id,
    publicKeyBundle: bundle.publicKeyBundle,
    fingerprint: bundle.publicKeyFingerprint,
    ...(isDelegate && { isDelegate }),
  };
}

/** System limits generous enough for any unit test. */
export const TEST_LIMITS: SystemLimits = {
  maxFileSize: 100 * 1024 * 1024,
  maxFilesPerCapsa: 100,
  maxTotalSize: 500 * 1024 * 1024,
};

/** A well-formed fingerprint that no test bundle has. */
export const OTHER_FINGERPRINT = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
