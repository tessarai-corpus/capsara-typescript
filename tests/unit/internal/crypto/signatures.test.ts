/// <reference types="vitest/globals" />
/**
 * Tests for CAPSARA-PQ1 capsa signatures
 * @module tests/unit/internal/crypto/signatures.test
 *
 * Tests signCanonicalString, verifyDual and verifyCanonicalString: a capsa carries one ML-DSA-87
 * and one ECDSA-P384-SHA384 signature over the UTF-8 bytes of its canonical string, and both
 * must verify. The canonical string itself is covered by the vector tests.
 */

import { loadPrivateKeyBundle } from '../../../../src/internal/crypto/key-generator.js';
import { signCanonicalString, verifyCanonicalString, verifyDual } from '../../../../src/internal/crypto/signatures.js';
import type { CapsaSignature } from '../../../../src/internal/types.js';
import { testKeyBundle } from '../../../fixtures/key-bundles.js';

const signer = loadPrivateKeyBundle(testKeyBundle(0).privateKeyBundle);
const other = loadPrivateKeyBundle(testKeyBundle(1).privateKeyBundle);

const CANONICAL = 'capsa_AAAAAAAAAAAAAAAAAAAAAA|3.0.0|100|CAPSARA-PQ1|party_creator|' + 'ab'.repeat(32);
const MESSAGE = Buffer.from(CANONICAL, 'utf8');

/** The two decoded signatures of a `signatures` array, in the form verifyDual takes. */
function decode(signatures: CapsaSignature[]): { mlDsa: Buffer; ecdsa: Buffer } {
  return {
    mlDsa: Buffer.from(signatures[0]!.signature, 'base64url'),
    ecdsa: Buffer.from(signatures[1]!.signature, 'base64url'),
  };
}

/** A copy of the bytes with one bit flipped at the given index. */
function flipBit(bytes: Uint8Array, index: number): Buffer {
  const copy = Buffer.from(bytes);
  copy[index] = copy[index]! ^ 0x01;
  return copy;
}

describe('signCanonicalString', () => {
  const signatures = signCanonicalString(CANONICAL, signer.keys);

  it('should return exactly [ML-DSA-87, ECDSA-P384-SHA384], in that order', () => {
    expect(signatures).toHaveLength(2);
    expect(signatures.map((entry) => entry.algorithm)).toEqual(['ML-DSA-87', 'ECDSA-P384-SHA384']);
  });

  it('should give each element only an algorithm and a signature', () => {
    for (const entry of signatures) {
      expect(Object.keys(entry).sort()).toEqual(['algorithm', 'signature']);
    }
  });

  it('should encode the signatures as unpadded base64url of 4627 and 96 bytes', () => {
    const { mlDsa, ecdsa } = decode(signatures);

    for (const entry of signatures) {
      expect(entry.signature).toMatch(/^[A-Za-z0-9_-]+$/);
    }
    expect(mlDsa.length).toBe(4627);
    expect(ecdsa.length).toBe(96);
    // Strict encoding: the text is exactly what re-encoding the bytes gives
    expect(mlDsa.toString('base64url')).toBe(signatures[0]!.signature);
    expect(ecdsa.toString('base64url')).toBe(signatures[1]!.signature);
  });

  it('should produce signatures that both verify', () => {
    expect(verifyDual(signer.publicKeys, MESSAGE, decode(signatures))).toEqual({
      mlDsa87: true,
      ecdsaP384: true,
      valid: true,
    });
  });

  it('should sign the UTF-8 bytes of the canonical string', () => {
    const canonical = 'capsa_AAAAAAAAAAAAAAAAAAAAAA|3.0.0|1|CAPSARA-PQ1|pärty|中文';
    const decoded = decode(signCanonicalString(canonical, signer.keys));

    expect(verifyDual(signer.publicKeys, Buffer.from(canonical, 'utf8'), decoded).valid).toBe(true);
    expect(verifyDual(signer.publicKeys, Buffer.from(canonical, 'latin1'), decoded).valid).toBe(false);
  });

  it('should produce fresh signatures on each call, each of which verifies', () => {
    const again = signCanonicalString(CANONICAL, signer.keys);

    expect(again[1]!.signature).not.toBe(signatures[1]!.signature);
    expect(verifyCanonicalString(CANONICAL, signer.publicKeys, decode(again))).toBe(true);
  });
});

describe('verifyDual', () => {
  const decoded = decode(signCanonicalString(CANONICAL, signer.keys));

  it('should be invalid when a bit of the ML-DSA-87 signature is flipped, the ECDSA half still true', () => {
    const verdict = verifyDual(signer.publicKeys, MESSAGE, { mlDsa: flipBit(decoded.mlDsa, 2000), ecdsa: decoded.ecdsa });

    expect(verdict).toEqual({ mlDsa87: false, ecdsaP384: true, valid: false });
  });

  it('should be invalid when a bit of the ECDSA signature is flipped, the ML-DSA-87 half still true', () => {
    const verdict = verifyDual(signer.publicKeys, MESSAGE, { mlDsa: decoded.mlDsa, ecdsa: flipBit(decoded.ecdsa, 50) });

    expect(verdict).toEqual({ mlDsa87: true, ecdsaP384: false, valid: false });
  });

  it('should fail both halves for a different message', () => {
    const verdict = verifyDual(signer.publicKeys, Buffer.from(`${CANONICAL}|tampered`, 'utf8'), decoded);

    expect(verdict).toEqual({ mlDsa87: false, ecdsaP384: false, valid: false });
  });

  it('should fail for a message that differs in one bit', () => {
    expect(verifyDual(signer.publicKeys, flipBit(MESSAGE, 0), decoded).valid).toBe(false);
  });

  it('should give false, not throw, for an ML-DSA-87 signature of the wrong length', () => {
    for (const mlDsa of [decoded.mlDsa.subarray(0, 4626), Buffer.concat([decoded.mlDsa, Buffer.alloc(1)]), Buffer.alloc(0)]) {
      expect(verifyDual(signer.publicKeys, MESSAGE, { mlDsa, ecdsa: decoded.ecdsa })).toEqual({
        mlDsa87: false,
        ecdsaP384: true,
        valid: false,
      });
    }
  });

  it('should give false, not throw, for an ECDSA signature of the wrong length', () => {
    for (const ecdsa of [decoded.ecdsa.subarray(0, 95), Buffer.concat([decoded.ecdsa, Buffer.alloc(1)]), Buffer.alloc(0)]) {
      expect(verifyDual(signer.publicKeys, MESSAGE, { mlDsa: decoded.mlDsa, ecdsa })).toEqual({
        mlDsa87: true,
        ecdsaP384: false,
        valid: false,
      });
    }
  });

  it('should fail when the two signatures are given in each other\'s place', () => {
    const verdict = verifyDual(signer.publicKeys, MESSAGE, { mlDsa: decoded.ecdsa, ecdsa: decoded.mlDsa });

    expect(verdict).toEqual({ mlDsa87: false, ecdsaP384: false, valid: false });
  });

  it('should fail both halves for signatures made with another key bundle', () => {
    const fromOther = decode(signCanonicalString(CANONICAL, other.keys));

    expect(verifyDual(other.publicKeys, MESSAGE, fromOther).valid).toBe(true);
    expect(verifyDual(signer.publicKeys, MESSAGE, fromOther)).toEqual({ mlDsa87: false, ecdsaP384: false, valid: false });
  });

  it('should be invalid when only one of the two signatures is from the right bundle', () => {
    const fromOther = decode(signCanonicalString(CANONICAL, other.keys));

    expect(verifyDual(signer.publicKeys, MESSAGE, { mlDsa: decoded.mlDsa, ecdsa: fromOther.ecdsa })).toEqual({
      mlDsa87: true,
      ecdsaP384: false,
      valid: false,
    });
    expect(verifyDual(signer.publicKeys, MESSAGE, { mlDsa: fromOther.mlDsa, ecdsa: decoded.ecdsa })).toEqual({
      mlDsa87: false,
      ecdsaP384: true,
      valid: false,
    });
  });
});

describe('verifyCanonicalString', () => {
  const decoded = decode(signCanonicalString(CANONICAL, signer.keys));

  it('should return true for the signed canonical string and the signer\'s public keys', () => {
    expect(verifyCanonicalString(CANONICAL, signer.publicKeys, decoded)).toBe(true);
  });

  it('should return false for a different canonical string', () => {
    expect(verifyCanonicalString(`${CANONICAL}|tampered`, signer.publicKeys, decoded)).toBe(false);
    expect(verifyCanonicalString('', signer.publicKeys, decoded)).toBe(false);
  });

  it('should return false for another bundle\'s public keys', () => {
    expect(verifyCanonicalString(CANONICAL, other.publicKeys, decoded)).toBe(false);
  });

  it('should return false when either signature is changed', () => {
    expect(verifyCanonicalString(CANONICAL, signer.publicKeys, { mlDsa: flipBit(decoded.mlDsa, 0), ecdsa: decoded.ecdsa })).toBe(false);
    expect(verifyCanonicalString(CANONICAL, signer.publicKeys, { mlDsa: decoded.mlDsa, ecdsa: flipBit(decoded.ecdsa, 0) })).toBe(false);
  });

  it('should return false, not throw, for signatures of the wrong length', () => {
    expect(verifyCanonicalString(CANONICAL, signer.publicKeys, { mlDsa: Buffer.alloc(0), ecdsa: Buffer.alloc(0) })).toBe(false);
  });
});
