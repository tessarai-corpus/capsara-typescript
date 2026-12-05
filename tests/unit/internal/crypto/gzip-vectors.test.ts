/**
 * The gzip-only-if-smaller rule against the shared parity vectors.
 * @file tests/unit/internal/crypto/gzip-vectors.test.ts
 */

import { describe, it, expect, vi, afterEach } from 'vitest';
import { parityVectors, type GzipCase } from '../../../fixtures/parity-vectors.js';

/** When set, the stubbed gzip returns this instead of compressing. */
const gzipOverride = vi.hoisted(() => ({ output: null as ((input: Buffer) => Buffer) | null }));

vi.mock('zlib', async (importOriginal) => {
  const actual = await importOriginal<typeof import('zlib')>();
  const gzip = (input: Buffer, options: import('zlib').ZlibOptions, callback: (error: Error | null, result: Buffer) => void): void => {
    if (gzipOverride.output) {
      callback(null, gzipOverride.output(input));
      return;
    }
    actual.gzip(input, options, callback);
  };
  return { ...actual, gzip, default: { ...actual, gzip } };
});

import { compressData, compressIfBeneficial } from '../../../../src/internal/crypto/compression.js';

/** The payload a vector describes. */
function caseData(c: GzipCase): Buffer {
  if (c.kind === 'repeat') return Buffer.alloc(c.length!, c.byte!);
  return Buffer.from(c.data!, 'base64');
}

const randomCase = parityVectors.gzip.cases.find((c) => c.name === 'random 1 KiB')!;

describe('compressIfBeneficial (parity vectors)', () => {
  afterEach(() => {
    gzipOverride.output = null;
  });

  for (const c of parityVectors.gzip.cases) {
    it(`gzip: ${c.name}`, async () => {
      const data = caseData(c);
      const r = await compressIfBeneficial(data);
      expect(r.compressed).toBe(c.compressed);
      if (c.compressed) expect(r.data.length).toBeLessThan(data.length);
      else expect(r.data.equals(data)).toBe(true);
    });
  }

  it('random 1 KiB really is incompressible (fixture sanity)', async () => {
    const data = Buffer.from(randomCase.data!, 'base64');
    expect((await compressData(data)).compressedSize).toBeGreaterThanOrEqual(data.length);
  });

  it('equal-size gzip output is not kept', async () => {
    gzipOverride.output = (input) => Buffer.alloc(input.length, 0x1f);
    const data = Buffer.alloc(1024, 65);
    const r = await compressIfBeneficial(data);
    expect(r.compressed).toBe(false);
    expect(r.data.equals(data)).toBe(true);
  });

  it('one-byte-smaller gzip output is kept', async () => {
    const smaller = Buffer.alloc(1023, 0x1f);
    gzipOverride.output = () => smaller;
    const r = await compressIfBeneficial(Buffer.alloc(1024, 65));
    expect(r.compressed).toBe(true);
    expect(r.data.equals(smaller)).toBe(true);
  });
});
