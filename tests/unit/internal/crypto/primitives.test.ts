/// <reference types="vitest/globals" />
/**
 * Tests for cryptographic primitives
 * @module tests/unit/internal/crypto/primitives.test
 *
 * Tests the one-call wrappers of primitives.ts: AES-256-GCM, SHA-256, SHA3-256, HKDF, HMAC,
 * secure random generation, ML-KEM-1024, ML-DSA-87 and P-384 (ECDH and ECDSA).
 */

import * as crypto from 'crypto';
import {
  generateMasterKey,
  generateIV,
  generateIvBytes,
  randomBytes,
  encryptAES,
  encryptAESRaw,
  decryptAESRaw,
  aesGcmEncrypt,
  aesGcmDecrypt,
  computeHash,
  sha256,
  sha3_256,
  hkdfSha256,
  hmacSha256,
  constantTimeEqual,
  mlKemPrivate,
  mlKemPublicRaw,
  mlKemPublicImport,
  mlKemEncapsulate,
  mlKemDecapsulate,
  mlDsaPrivate,
  mlDsaPublicRaw,
  mlDsaSign,
  mlDsaVerify,
  p384Private,
  p384PublicRaw,
  p384PublicImport,
  p384Generate,
  p384Ecdh,
  ecdsaSign,
  ecdsaVerify,
} from '../../../../src/internal/crypto/primitives.js';
import type { AESEncryptionResult } from '../../../../src/internal/types.js';

/** Decrypts the base64url result of encryptAES with decryptAESRaw. */
function decryptResult(encrypted: AESEncryptionResult, key: Buffer): Buffer {
  return decryptAESRaw(
    Buffer.from(encrypted.encryptedData, 'base64url'),
    key,
    Buffer.from(encrypted.iv, 'base64url'),
    Buffer.from(encrypted.authTag, 'base64url')
  );
}

/** A copy of the bytes with one bit flipped at the given index. */
function flipBit(bytes: Uint8Array, index: number): Buffer {
  const copy = Buffer.from(bytes);
  copy[index] = copy[index]! ^ 0x01;
  return copy;
}

describe('generateMasterKey', () => {
  describe('Output Format', () => {
    it('should return a Buffer', () => {
      const key = generateMasterKey();
      expect(Buffer.isBuffer(key)).toBe(true);
    });

    it('should return exactly 32 bytes (256 bits)', () => {
      const key = generateMasterKey();
      expect(key.length).toBe(32);
    });
  });

  describe('Randomness', () => {
    it('should generate different keys on each call', () => {
      const key1 = generateMasterKey();
      const key2 = generateMasterKey();
      expect(key1.equals(key2)).toBe(false);
    });

    it('should generate unique keys across many calls', () => {
      const keys = new Set<string>();
      const iterations = 100;

      for (let i = 0; i < iterations; i++) {
        keys.add(generateMasterKey().toString('hex'));
      }

      expect(keys.size).toBe(iterations);
    });

    it('should have good byte distribution', () => {
      // Generate multiple keys and check byte value distribution
      const byteCounts = new Map<number, number>();
      const keyCount = 100;

      for (let i = 0; i < keyCount; i++) {
        const key = generateMasterKey();
        for (const byte of key) {
          byteCounts.set(byte, (byteCounts.get(byte) || 0) + 1);
        }
      }

      // With 3200 bytes (100 keys * 32 bytes), expect roughly uniform distribution
      // across 256 possible byte values. At least 200 unique values should appear.
      expect(byteCounts.size).toBeGreaterThan(200);
    });
  });
});

describe('randomBytes', () => {
  it('should return a Buffer of the requested length', () => {
    expect(Buffer.isBuffer(randomBytes(64))).toBe(true);
    expect(randomBytes(64).length).toBe(64);
    expect(randomBytes(0).length).toBe(0);
  });

  it('should return different bytes on each call', () => {
    expect(randomBytes(32).equals(randomBytes(32))).toBe(false);
  });
});

describe('generateIV', () => {
  describe('Output Format', () => {
    it('should return a string', () => {
      const iv = generateIV();
      expect(typeof iv).toBe('string');
    });

    it('should return base64url-encoded value', () => {
      const iv = generateIV();
      // base64url uses only A-Z, a-z, 0-9, -, _
      const base64urlRegex = /^[A-Za-z0-9_-]+$/;
      expect(base64urlRegex.test(iv)).toBe(true);
    });

    it('should decode to exactly 12 bytes (96 bits)', () => {
      const iv = generateIV();
      const decoded = Buffer.from(iv, 'base64url');
      expect(decoded.length).toBe(12);
    });

    it('should have correct base64url length for 12 bytes', () => {
      const iv = generateIV();
      // 12 bytes = 96 bits, base64url encodes 6 bits per char
      // 96 / 6 = 16 characters (no padding in base64url)
      expect(iv.length).toBe(16);
    });
  });

  describe('Randomness', () => {
    it('should generate different IVs on each call', () => {
      const iv1 = generateIV();
      const iv2 = generateIV();
      expect(iv1).not.toBe(iv2);
    });

    it('should generate unique IVs across many calls', () => {
      const ivs = new Set<string>();
      const iterations = 1000;

      for (let i = 0; i < iterations; i++) {
        ivs.add(generateIV());
      }

      expect(ivs.size).toBe(iterations);
    });
  });
});

describe('generateIvBytes', () => {
  it('should return a 12-byte Buffer', () => {
    const iv = generateIvBytes();
    expect(Buffer.isBuffer(iv)).toBe(true);
    expect(iv.length).toBe(12);
  });

  it('should generate different IVs on each call', () => {
    expect(generateIvBytes().equals(generateIvBytes())).toBe(false);
  });
});

describe('encryptAES', () => {
  let validKey: Buffer;

  beforeEach(() => {
    validKey = generateMasterKey();
  });

  describe('Successful Encryption', () => {
    it('should return an object with encryptedData, iv, and authTag', () => {
      const data = Buffer.from('test data');
      const result = encryptAES(data, validKey);

      expect(result).toHaveProperty('encryptedData');
      expect(result).toHaveProperty('iv');
      expect(result).toHaveProperty('authTag');
    });

    it('should return base64url-encoded encryptedData', () => {
      const data = Buffer.from('test data');
      const result = encryptAES(data, validKey);
      const base64urlRegex = /^[A-Za-z0-9_-]*$/;

      expect(base64urlRegex.test(result.encryptedData)).toBe(true);
    });

    it('should return base64url-encoded iv that decodes to 12 bytes', () => {
      const data = Buffer.from('test data');
      const result = encryptAES(data, validKey);

      const ivBuffer = Buffer.from(result.iv, 'base64url');
      expect(ivBuffer.length).toBe(12);
    });

    it('should return base64url-encoded authTag that decodes to 16 bytes', () => {
      const data = Buffer.from('test data');
      const result = encryptAES(data, validKey);

      const authTagBuffer = Buffer.from(result.authTag, 'base64url');
      expect(authTagBuffer.length).toBe(16);
    });

    it('should produce different ciphertext for same plaintext (random IV)', () => {
      const data = Buffer.from('identical data');
      const result1 = encryptAES(data, validKey);
      const result2 = encryptAES(data, validKey);

      expect(result1.iv).not.toBe(result2.iv);
      expect(result1.encryptedData).not.toBe(result2.encryptedData);
    });

    it('should encrypt empty buffer', () => {
      const data = Buffer.from('');
      const result = encryptAES(data, validKey);

      expect(result.encryptedData).toBe('');
      expect(Buffer.from(result.iv, 'base64url').length).toBe(12);
      expect(Buffer.from(result.authTag, 'base64url').length).toBe(16);
    });

    it('should encrypt large data', () => {
      const data = crypto.randomBytes(64 * 1024); // 64 KiB
      const result = encryptAES(data, validKey);

      expect(result.encryptedData).toBeDefined();
      const ciphertext = Buffer.from(result.encryptedData, 'base64url');
      expect(ciphertext.length).toBe(data.length);
    });

    it('should encrypt binary data with all byte values', () => {
      // Create buffer with all possible byte values
      const data = Buffer.alloc(256);
      for (let i = 0; i < 256; i++) {
        data[i] = i;
      }

      const result = encryptAES(data, validKey);
      expect(decryptResult(result, validKey).equals(data)).toBe(true);
    });
  });

  describe('Caller-Supplied IV', () => {
    it('should use the IV it is given', () => {
      const iv = generateIvBytes();
      const result = encryptAES(Buffer.from('test data'), validKey, iv);

      expect(result.iv).toBe(iv.toString('base64url'));
    });

    it('should be deterministic for the same key, IV and plaintext', () => {
      const iv = generateIvBytes();
      const data = Buffer.from('identical data');

      expect(encryptAES(data, validKey, iv)).toEqual(encryptAES(data, validKey, iv));
    });

    it('should throw for an IV that is not 12 bytes', () => {
      const data = Buffer.from('test');

      expect(() => encryptAES(data, validKey, Buffer.alloc(8))).toThrow('Invalid IV: must be 12 bytes');
      expect(() => encryptAES(data, validKey, Buffer.alloc(16))).toThrow('Invalid IV: must be 12 bytes');
      expect(() => encryptAES(data, validKey, Buffer.alloc(0))).toThrow('Invalid IV: must be 12 bytes');
    });
  });

  describe('Key Validation', () => {
    it('should throw error for key shorter than 32 bytes', () => {
      const shortKey = Buffer.alloc(16); // 128 bits
      const data = Buffer.from('test');

      expect(() => encryptAES(data, shortKey)).toThrow(
        'Invalid key length: expected 32 bytes (AES-256), got 16 bytes'
      );
    });

    it('should throw error for key longer than 32 bytes', () => {
      const longKey = Buffer.alloc(64); // 512 bits
      const data = Buffer.from('test');

      expect(() => encryptAES(data, longKey)).toThrow(
        'Invalid key length: expected 32 bytes (AES-256), got 64 bytes'
      );
    });

    it('should throw error for empty key', () => {
      const emptyKey = Buffer.alloc(0);
      const data = Buffer.from('test');

      expect(() => encryptAES(data, emptyKey)).toThrow(
        'Invalid key length: expected 32 bytes (AES-256), got 0 bytes'
      );
    });

    it('should throw error for 31-byte key (off by one)', () => {
      const almostKey = Buffer.alloc(31);
      const data = Buffer.from('test');

      expect(() => encryptAES(data, almostKey)).toThrow(
        'Invalid key length: expected 32 bytes (AES-256), got 31 bytes'
      );
    });

    it('should throw error for 33-byte key (off by one)', () => {
      const almostKey = Buffer.alloc(33);
      const data = Buffer.from('test');

      expect(() => encryptAES(data, almostKey)).toThrow(
        'Invalid key length: expected 32 bytes (AES-256), got 33 bytes'
      );
    });
  });
});

describe('encryptAESRaw', () => {
  it('should return raw Buffers: ciphertext of the plaintext length, 12-byte IV, 16-byte tag', () => {
    const key = generateMasterKey();
    const data = Buffer.from('raw buffers');
    const result = encryptAESRaw(data, key);

    expect(Buffer.isBuffer(result.encryptedData)).toBe(true);
    expect(result.encryptedData.length).toBe(data.length);
    expect(result.iv.length).toBe(12);
    expect(result.authTag.length).toBe(16);
  });

  it('should agree with encryptAES for the same key and IV', () => {
    const key = generateMasterKey();
    const iv = generateIvBytes();
    const data = Buffer.from('same result in both encodings');

    const raw = encryptAESRaw(data, key, iv);
    const encoded = encryptAES(data, key, iv);

    expect(raw.iv.equals(iv)).toBe(true);
    expect(raw.encryptedData.toString('base64url')).toBe(encoded.encryptedData);
    expect(raw.authTag.toString('base64url')).toBe(encoded.authTag);
  });

  it('should throw for a key that is not 32 bytes', () => {
    expect(() => encryptAESRaw(Buffer.from('test'), Buffer.alloc(16))).toThrow(
      'Invalid key length: expected 32 bytes (AES-256), got 16 bytes'
    );
  });
});

describe('decryptAESRaw', () => {
  let validKey: Buffer;

  beforeEach(() => {
    validKey = generateMasterKey();
  });

  describe('Successful Decryption', () => {
    it('should decrypt to original plaintext', () => {
      const originalData = Buffer.from('Hello, World!');
      const encrypted = encryptAESRaw(originalData, validKey);

      const decrypted = decryptAESRaw(encrypted.encryptedData, validKey, encrypted.iv, encrypted.authTag);

      expect(decrypted.equals(originalData)).toBe(true);
    });

    it('should decrypt empty data', () => {
      const originalData = Buffer.from('');
      const encrypted = encryptAESRaw(originalData, validKey);

      const decrypted = decryptAESRaw(encrypted.encryptedData, validKey, encrypted.iv, encrypted.authTag);

      expect(decrypted.equals(originalData)).toBe(true);
      expect(decrypted.length).toBe(0);
    });

    it('should decrypt large data', () => {
      const originalData = crypto.randomBytes(1024 * 100); // 100 KB
      const encrypted = encryptAESRaw(originalData, validKey);

      const decrypted = decryptAESRaw(encrypted.encryptedData, validKey, encrypted.iv, encrypted.authTag);

      expect(decrypted.equals(originalData)).toBe(true);
    });

    it('should decrypt binary data with all byte values', () => {
      const originalData = Buffer.alloc(256);
      for (let i = 0; i < 256; i++) {
        originalData[i] = i;
      }
      const encrypted = encryptAESRaw(originalData, validKey);

      const decrypted = decryptAESRaw(encrypted.encryptedData, validKey, encrypted.iv, encrypted.authTag);

      expect(decrypted.equals(originalData)).toBe(true);
    });

    it('should decrypt UTF-8 text with special characters', () => {
      const originalData = Buffer.from('Unicode: \u{1F600} 中文 éèê');
      const encrypted = encryptAESRaw(originalData, validKey);

      const decrypted = decryptAESRaw(encrypted.encryptedData, validKey, encrypted.iv, encrypted.authTag);

      expect(decrypted.toString('utf-8')).toBe(originalData.toString('utf-8'));
    });

    it('should decrypt the base64url output of encryptAES once decoded', () => {
      const originalData = Buffer.from('encoded then decoded');
      const encrypted = encryptAES(originalData, validKey);

      expect(decryptResult(encrypted, validKey).equals(originalData)).toBe(true);
    });
  });

  describe('Key Validation', () => {
    it('should throw error for key shorter than 32 bytes', () => {
      const encrypted = encryptAESRaw(Buffer.from('test'), validKey);
      const shortKey = Buffer.alloc(16);

      expect(() =>
        decryptAESRaw(encrypted.encryptedData, shortKey, encrypted.iv, encrypted.authTag)
      ).toThrow('Invalid key length: expected 32 bytes (AES-256), got 16 bytes');
    });

    it('should throw error for key longer than 32 bytes', () => {
      const encrypted = encryptAESRaw(Buffer.from('test'), validKey);
      const longKey = Buffer.alloc(64);

      expect(() =>
        decryptAESRaw(encrypted.encryptedData, longKey, encrypted.iv, encrypted.authTag)
      ).toThrow('Invalid key length: expected 32 bytes (AES-256), got 64 bytes');
    });

    it('should throw error for empty key', () => {
      const encrypted = encryptAESRaw(Buffer.from('test'), validKey);
      const emptyKey = Buffer.alloc(0);

      expect(() =>
        decryptAESRaw(encrypted.encryptedData, emptyKey, encrypted.iv, encrypted.authTag)
      ).toThrow('Invalid key length: expected 32 bytes (AES-256), got 0 bytes');
    });
  });

  describe('IV Validation', () => {
    it('should throw error for IV that is too short', () => {
      const encrypted = encryptAESRaw(Buffer.from('test'), validKey);

      expect(() =>
        decryptAESRaw(encrypted.encryptedData, validKey, Buffer.alloc(8), encrypted.authTag)
      ).toThrow('Invalid IV: must be 12 bytes');
    });

    it('should throw error for IV too long', () => {
      const encrypted = encryptAESRaw(Buffer.from('test'), validKey);

      expect(() =>
        decryptAESRaw(encrypted.encryptedData, validKey, Buffer.alloc(16), encrypted.authTag)
      ).toThrow('Invalid IV: must be 12 bytes');
    });

    it('should throw error for empty IV', () => {
      const encrypted = encryptAESRaw(Buffer.from('test'), validKey);

      expect(() =>
        decryptAESRaw(encrypted.encryptedData, validKey, Buffer.alloc(0), encrypted.authTag)
      ).toThrow('Invalid IV: must be 12 bytes');
    });
  });

  describe('Auth Tag Validation', () => {
    it('should throw error for auth tag that is too short', () => {
      const encrypted = encryptAESRaw(Buffer.from('test'), validKey);

      expect(() =>
        decryptAESRaw(encrypted.encryptedData, validKey, encrypted.iv, Buffer.alloc(8))
      ).toThrow('Invalid auth tag: must be 16 bytes');
    });

    it('should throw error for auth tag too long', () => {
      const encrypted = encryptAESRaw(Buffer.from('test'), validKey);

      expect(() =>
        decryptAESRaw(encrypted.encryptedData, validKey, encrypted.iv, Buffer.alloc(32))
      ).toThrow('Invalid auth tag: must be 16 bytes');
    });

    it('should throw error for a truncated (12-byte) auth tag', () => {
      const encrypted = encryptAESRaw(Buffer.from('test'), validKey);

      expect(() =>
        decryptAESRaw(encrypted.encryptedData, validKey, encrypted.iv, encrypted.authTag.subarray(0, 12))
      ).toThrow('Invalid auth tag: must be 16 bytes');
    });

    it('should throw error for empty auth tag', () => {
      const encrypted = encryptAESRaw(Buffer.from('test'), validKey);

      expect(() =>
        decryptAESRaw(encrypted.encryptedData, validKey, encrypted.iv, Buffer.alloc(0))
      ).toThrow('Invalid auth tag: must be 16 bytes');
    });
  });

  describe('Authentication Failure Detection', () => {
    const failure = 'AES-GCM decryption failed: authentication failed or corrupted ciphertext';

    it('should throw error when ciphertext is tampered', () => {
      const encrypted = encryptAESRaw(Buffer.from('test'), validKey);
      const tamperedCiphertext = flipBit(encrypted.encryptedData, 0);

      expect(() =>
        decryptAESRaw(tamperedCiphertext, validKey, encrypted.iv, encrypted.authTag)
      ).toThrow(failure);
    });

    it('should throw error when ciphertext is truncated', () => {
      const encrypted = encryptAESRaw(Buffer.from('test data'), validKey);

      expect(() =>
        decryptAESRaw(encrypted.encryptedData.subarray(0, 4), validKey, encrypted.iv, encrypted.authTag)
      ).toThrow(failure);
    });

    it('should throw error when auth tag is tampered', () => {
      const encrypted = encryptAESRaw(Buffer.from('test'), validKey);
      const tamperedTag = flipBit(encrypted.authTag, 15);

      expect(() =>
        decryptAESRaw(encrypted.encryptedData, validKey, encrypted.iv, tamperedTag)
      ).toThrow(failure);
    });

    it('should throw error when wrong key is used', () => {
      const encrypted = encryptAESRaw(Buffer.from('test'), validKey);
      const wrongKey = generateMasterKey();

      expect(() =>
        decryptAESRaw(encrypted.encryptedData, wrongKey, encrypted.iv, encrypted.authTag)
      ).toThrow(failure);
    });

    it('should throw error when IV is from different encryption', () => {
      const encrypted = encryptAESRaw(Buffer.from('test'), validKey);
      const otherIV = flipBit(encrypted.iv, 0);

      expect(() =>
        decryptAESRaw(encrypted.encryptedData, validKey, otherIV, encrypted.authTag)
      ).toThrow(failure);
    });
  });

  describe('Round-Trip Encryption', () => {
    it('should successfully encrypt and decrypt multiple times', () => {
      const testData = [
        Buffer.from(''),
        Buffer.from('a'),
        Buffer.from('short'),
        Buffer.from('medium length string for testing'),
        crypto.randomBytes(1000),
      ];

      for (const data of testData) {
        const encrypted = encryptAESRaw(data, validKey);
        const decrypted = decryptAESRaw(encrypted.encryptedData, validKey, encrypted.iv, encrypted.authTag);
        expect(decrypted.equals(data)).toBe(true);
      }
    });
  });
});

describe('aesGcmEncrypt / aesGcmDecrypt', () => {
  const key = crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);
  const aad = Buffer.from('associated data that is authenticated, not encrypted');
  const plaintext = Buffer.from('thirty-two bytes of master key!!');

  it('should round-trip with associated data', () => {
    const { ciphertext, tag } = aesGcmEncrypt(key, iv, aad, plaintext);

    expect(ciphertext.length).toBe(plaintext.length);
    expect(tag.length).toBe(16);
    expect(ciphertext.equals(plaintext)).toBe(false);
    expect(aesGcmDecrypt(key, iv, aad, ciphertext, tag)?.equals(plaintext)).toBe(true);
  });

  it('should round-trip without associated data (null)', () => {
    const { ciphertext, tag } = aesGcmEncrypt(key, iv, null, plaintext);

    expect(aesGcmDecrypt(key, iv, null, ciphertext, tag)?.equals(plaintext)).toBe(true);
  });

  it('should bind the associated data: the tag differs and other data does not decrypt', () => {
    const withAad = aesGcmEncrypt(key, iv, aad, plaintext);
    const withoutAad = aesGcmEncrypt(key, iv, null, plaintext);

    // The associated data changes the tag, never the ciphertext
    expect(withAad.ciphertext.equals(withoutAad.ciphertext)).toBe(true);
    expect(withAad.tag.equals(withoutAad.tag)).toBe(false);

    expect(aesGcmDecrypt(key, iv, Buffer.from('other associated data'), withAad.ciphertext, withAad.tag)).toBeNull();
    expect(aesGcmDecrypt(key, iv, null, withAad.ciphertext, withAad.tag)).toBeNull();
    expect(aesGcmDecrypt(key, iv, aad, withoutAad.ciphertext, withoutAad.tag)).toBeNull();
  });

  it('should return null, not throw, on a bad tag', () => {
    const { ciphertext, tag } = aesGcmEncrypt(key, iv, aad, plaintext);

    expect(aesGcmDecrypt(key, iv, aad, ciphertext, flipBit(tag, 0))).toBeNull();
    expect(aesGcmDecrypt(key, iv, aad, ciphertext, Buffer.alloc(16))).toBeNull();
  });

  it('should return null on a tampered ciphertext, a wrong key or a wrong IV', () => {
    const { ciphertext, tag } = aesGcmEncrypt(key, iv, aad, plaintext);

    expect(aesGcmDecrypt(key, iv, aad, flipBit(ciphertext, 5), tag)).toBeNull();
    expect(aesGcmDecrypt(crypto.randomBytes(32), iv, aad, ciphertext, tag)).toBeNull();
    expect(aesGcmDecrypt(key, flipBit(iv, 0), aad, ciphertext, tag)).toBeNull();
  });

  it('should return null for a key, IV or tag of the wrong length', () => {
    const { ciphertext, tag } = aesGcmEncrypt(key, iv, aad, plaintext);

    expect(aesGcmDecrypt(key.subarray(0, 16), iv, aad, ciphertext, tag)).toBeNull();
    expect(aesGcmDecrypt(key, Buffer.alloc(16), aad, ciphertext, tag)).toBeNull();
    expect(aesGcmDecrypt(key, iv, aad, ciphertext, tag.subarray(0, 12))).toBeNull();
    expect(aesGcmDecrypt(key, iv, aad, ciphertext, Buffer.alloc(0))).toBeNull();
  });

  it('should throw when encrypting with a key or IV of the wrong length', () => {
    expect(() => aesGcmEncrypt(Buffer.alloc(31), iv, aad, plaintext)).toThrow(
      'Invalid key length: expected 32 bytes (AES-256), got 31 bytes'
    );
    expect(() => aesGcmEncrypt(key, Buffer.alloc(11), aad, plaintext)).toThrow('Invalid IV: must be 12 bytes');
  });

  it('should be deterministic for the same key, IV, associated data and plaintext', () => {
    const first = aesGcmEncrypt(key, iv, aad, plaintext);
    const second = aesGcmEncrypt(key, iv, aad, plaintext);

    expect(first.ciphertext.equals(second.ciphertext)).toBe(true);
    expect(first.tag.equals(second.tag)).toBe(true);
  });
});

describe('computeHash', () => {
  describe('Output Format', () => {
    it('should return a string', () => {
      const hash = computeHash(Buffer.from('test'));
      expect(typeof hash).toBe('string');
    });

    it('should return lowercase hex', () => {
      const hash = computeHash(Buffer.from('test'));
      const lowercaseHexRegex = /^[a-f0-9]+$/;
      expect(lowercaseHexRegex.test(hash)).toBe(true);
    });

    it('should return 64-character hex string (256 bits)', () => {
      const hash = computeHash(Buffer.from('test'));
      expect(hash.length).toBe(64);
    });
  });

  describe('Correctness', () => {
    it('should produce known SHA-256 hash for "hello"', () => {
      // Known SHA-256 hash of "hello"
      const expectedHash = '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824';
      const hash = computeHash(Buffer.from('hello'));
      expect(hash).toBe(expectedHash);
    });

    it('should produce known SHA-256 hash for empty string', () => {
      // Known SHA-256 hash of empty string
      const expectedHash = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
      const hash = computeHash(Buffer.from(''));
      expect(hash).toBe(expectedHash);
    });

    it('should produce same hash for same input', () => {
      const data = Buffer.from('consistent data');
      const hash1 = computeHash(data);
      const hash2 = computeHash(data);
      expect(hash1).toBe(hash2);
    });

    it('should produce different hash for different input', () => {
      const hash1 = computeHash(Buffer.from('data1'));
      const hash2 = computeHash(Buffer.from('data2'));
      expect(hash1).not.toBe(hash2);
    });
  });

  describe('Edge Cases', () => {
    it('should hash empty buffer', () => {
      const hash = computeHash(Buffer.from(''));
      expect(hash.length).toBe(64);
    });

    it('should hash single byte', () => {
      const hash = computeHash(Buffer.from([0x00]));
      expect(hash.length).toBe(64);
    });

    it('should hash large data', () => {
      const largeData = crypto.randomBytes(64 * 1024); // 64 KiB
      const hash = computeHash(largeData);
      expect(hash.length).toBe(64);
    });

    it('should hash binary data with all byte values', () => {
      const data = Buffer.alloc(256);
      for (let i = 0; i < 256; i++) {
        data[i] = i;
      }
      const hash = computeHash(data);
      expect(hash.length).toBe(64);
    });
  });

  describe('Case Sensitivity', () => {
    it('should always return lowercase hash', () => {
      // Hash multiple random inputs and verify all are lowercase
      for (let i = 0; i < 100; i++) {
        const hash = computeHash(crypto.randomBytes(32));
        expect(hash).toBe(hash.toLowerCase());
        expect(hash).not.toMatch(/[A-F]/); // No uppercase hex
      }
    });
  });
});

describe('sha256', () => {
  it('should return the 32 raw bytes of the known SHA-256 of "abc"', () => {
    const digest = sha256(Buffer.from('abc'));

    expect(Buffer.isBuffer(digest)).toBe(true);
    expect(digest.length).toBe(32);
    expect(digest.toString('hex')).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  });

  it('should be the raw form of computeHash', () => {
    const data = crypto.randomBytes(100);
    expect(sha256(data).toString('hex')).toBe(computeHash(data));
  });
});

describe('sha3_256', () => {
  it('should produce the known SHA3-256 of the empty string', () => {
    expect(sha3_256(Buffer.alloc(0)).toString('hex')).toBe(
      'a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a'
    );
  });

  it('should produce the known SHA3-256 of "abc"', () => {
    expect(sha3_256(Buffer.from('abc')).toString('hex')).toBe(
      '3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532'
    );
  });

  it('should return 32 bytes that are not the SHA-256 of the same input', () => {
    const data = Buffer.from('abc');
    expect(sha3_256(data).length).toBe(32);
    expect(sha3_256(data).equals(sha256(data))).toBe(false);
  });
});

describe('hkdfSha256', () => {
  it('should produce the RFC 5869 test case 1 output', () => {
    const ikm = Buffer.alloc(22, 0x0b);
    const salt = Buffer.from('000102030405060708090a0b0c', 'hex');
    const info = Buffer.from('f0f1f2f3f4f5f6f7f8f9', 'hex');

    const okm = hkdfSha256(ikm, salt, info, 42);

    expect(Buffer.isBuffer(okm)).toBe(true);
    expect(okm.toString('hex')).toBe(
      '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865'
    );
  });

  it('should return exactly the requested number of bytes', () => {
    const ikm = crypto.randomBytes(32);
    expect(hkdfSha256(ikm, Buffer.from('salt'), Buffer.from('info'), 32).length).toBe(32);
    expect(hkdfSha256(ikm, Buffer.from('salt'), Buffer.from('info'), 16).length).toBe(16);
  });

  it('should be deterministic and depend on the key material, the salt and the info', () => {
    const ikm = crypto.randomBytes(32);
    const salt = Buffer.from('salt');
    const info = Buffer.from('info');
    const base = hkdfSha256(ikm, salt, info, 32);

    expect(hkdfSha256(ikm, salt, info, 32).equals(base)).toBe(true);
    expect(hkdfSha256(crypto.randomBytes(32), salt, info, 32).equals(base)).toBe(false);
    expect(hkdfSha256(ikm, Buffer.from('other salt'), info, 32).equals(base)).toBe(false);
    expect(hkdfSha256(ikm, salt, Buffer.from('other info'), 32).equals(base)).toBe(false);
  });
});

describe('hmacSha256', () => {
  it('should produce the RFC 4231 test case 1 output', () => {
    const mac = hmacSha256(Buffer.alloc(20, 0x0b), Buffer.from('Hi There'));

    expect(Buffer.isBuffer(mac)).toBe(true);
    expect(mac.toString('hex')).toBe('b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7');
  });

  it('should depend on the key and on the data', () => {
    const key = crypto.randomBytes(32);
    const data = Buffer.from('message');
    const base = hmacSha256(key, data);

    expect(base.length).toBe(32);
    expect(hmacSha256(key, data).equals(base)).toBe(true);
    expect(hmacSha256(crypto.randomBytes(32), data).equals(base)).toBe(false);
    expect(hmacSha256(key, Buffer.from('other message')).equals(base)).toBe(false);
  });
});

describe('constantTimeEqual', () => {
  it('should return true for equal byte strings', () => {
    const bytes = crypto.randomBytes(32);

    expect(constantTimeEqual(bytes, Buffer.from(bytes))).toBe(true);
    expect(constantTimeEqual(new Uint8Array([1, 2, 3]), Buffer.from([1, 2, 3]))).toBe(true);
    expect(constantTimeEqual(Buffer.alloc(0), Buffer.alloc(0))).toBe(true);
  });

  it('should return false for byte strings of the same length that differ', () => {
    const bytes = crypto.randomBytes(32);

    expect(constantTimeEqual(bytes, flipBit(bytes, 0))).toBe(false);
    expect(constantTimeEqual(bytes, flipBit(bytes, 31))).toBe(false);
  });

  it('should return false, not throw, for byte strings of different lengths', () => {
    const bytes = crypto.randomBytes(32);

    expect(constantTimeEqual(bytes, bytes.subarray(0, 31))).toBe(false);
    expect(constantTimeEqual(Buffer.alloc(0), Buffer.alloc(1))).toBe(false);
  });
});

describe('ML-KEM-1024', () => {
  const seed = crypto.randomBytes(64);

  it('should derive a 1568-byte public key from a 64-byte seed', () => {
    const publicKey = mlKemPublicRaw(mlKemPrivate(seed));

    expect(Buffer.isBuffer(publicKey)).toBe(true);
    expect(publicKey.length).toBe(1568);
  });

  it('should derive the same public key from the same seed and another from another seed', () => {
    const publicKey = mlKemPublicRaw(mlKemPrivate(seed));

    expect(mlKemPublicRaw(mlKemPrivate(Buffer.from(seed))).equals(publicKey)).toBe(true);
    expect(mlKemPublicRaw(mlKemPrivate(crypto.randomBytes(64))).equals(publicKey)).toBe(false);
  });

  it('should round-trip encapsulate and decapsulate', () => {
    const privateKey = mlKemPrivate(seed);
    const { ciphertext, sharedSecret } = mlKemEncapsulate(mlKemPublicRaw(privateKey));

    expect(ciphertext.length).toBe(1568);
    expect(sharedSecret.length).toBe(32);
    expect(mlKemDecapsulate(privateKey, ciphertext).equals(sharedSecret)).toBe(true);
  });

  it('should give a fresh ciphertext and shared secret on each encapsulation', () => {
    const publicKey = mlKemPublicRaw(mlKemPrivate(seed));
    const first = mlKemEncapsulate(publicKey);
    const second = mlKemEncapsulate(publicKey);

    expect(first.ciphertext.equals(second.ciphertext)).toBe(false);
    expect(first.sharedSecret.equals(second.sharedSecret)).toBe(false);
  });

  it('should give another shared secret to a private key the ciphertext was not made for', () => {
    const { ciphertext, sharedSecret } = mlKemEncapsulate(mlKemPublicRaw(mlKemPrivate(seed)));
    const otherPrivateKey = mlKemPrivate(crypto.randomBytes(64));

    const secret = mlKemDecapsulate(otherPrivateKey, ciphertext);

    expect(secret.length).toBe(32);
    expect(secret.equals(sharedSecret)).toBe(false);
  });

  it('should throw for a seed that is not 64 bytes', () => {
    expect(() => mlKemPrivate(crypto.randomBytes(63))).toThrow('ML-KEM-1024 seed must be 64 bytes');
    expect(() => mlKemPrivate(crypto.randomBytes(32))).toThrow('ML-KEM-1024 seed must be 64 bytes');
    expect(() => mlKemPrivate(Buffer.alloc(0))).toThrow('ML-KEM-1024 seed must be 64 bytes');
  });

  it('should refuse to import a public key of the wrong length', () => {
    const publicKey = mlKemPublicRaw(mlKemPrivate(seed));

    expect(() => mlKemPublicImport(publicKey)).not.toThrow();
    expect(() => mlKemPublicImport(publicKey.subarray(0, 1567))).toThrow();
    expect(() => mlKemEncapsulate(Buffer.alloc(0))).toThrow();
  });
});

describe('ML-DSA-87', () => {
  const seed = crypto.randomBytes(32);
  const message = Buffer.from('a message to sign');

  it('should derive a 2592-byte public key from a 32-byte seed', () => {
    const publicKey = mlDsaPublicRaw(mlDsaPrivate(seed));

    expect(Buffer.isBuffer(publicKey)).toBe(true);
    expect(publicKey.length).toBe(2592);
  });

  it('should derive the same public key from the same seed and another from another seed', () => {
    const publicKey = mlDsaPublicRaw(mlDsaPrivate(seed));

    expect(mlDsaPublicRaw(mlDsaPrivate(Buffer.from(seed))).equals(publicKey)).toBe(true);
    expect(mlDsaPublicRaw(mlDsaPrivate(crypto.randomBytes(32))).equals(publicKey)).toBe(false);
  });

  it('should sign with a 4627-byte signature that verifies', () => {
    const privateKey = mlDsaPrivate(seed);
    const signature = mlDsaSign(privateKey, message);

    expect(signature.length).toBe(4627);
    expect(mlDsaVerify(mlDsaPublicRaw(privateKey), message, signature)).toBe(true);
  });

  it('should sign hedged: two signatures of one message differ and both verify', () => {
    const privateKey = mlDsaPrivate(seed);
    const publicKey = mlDsaPublicRaw(privateKey);
    const first = mlDsaSign(privateKey, message);
    const second = mlDsaSign(privateKey, message);

    expect(first.equals(second)).toBe(false);
    expect(mlDsaVerify(publicKey, message, first)).toBe(true);
    expect(mlDsaVerify(publicKey, message, second)).toBe(true);
  });

  it('should sign and verify an empty message', () => {
    const privateKey = mlDsaPrivate(seed);
    const signature = mlDsaSign(privateKey, Buffer.alloc(0));

    expect(mlDsaVerify(mlDsaPublicRaw(privateKey), Buffer.alloc(0), signature)).toBe(true);
  });

  it('should not verify another message, a changed signature or another public key', () => {
    const privateKey = mlDsaPrivate(seed);
    const publicKey = mlDsaPublicRaw(privateKey);
    const signature = mlDsaSign(privateKey, message);
    const otherPublicKey = mlDsaPublicRaw(mlDsaPrivate(crypto.randomBytes(32)));

    expect(mlDsaVerify(publicKey, Buffer.from('another message'), signature)).toBe(false);
    expect(mlDsaVerify(publicKey, message, flipBit(signature, 100))).toBe(false);
    expect(mlDsaVerify(otherPublicKey, message, signature)).toBe(false);
  });

  it('should return false, not throw, for a signature or public key of the wrong length', () => {
    const privateKey = mlDsaPrivate(seed);
    const publicKey = mlDsaPublicRaw(privateKey);
    const signature = mlDsaSign(privateKey, message);

    expect(mlDsaVerify(publicKey, message, signature.subarray(0, 4626))).toBe(false);
    expect(mlDsaVerify(publicKey, message, Buffer.alloc(0))).toBe(false);
    expect(mlDsaVerify(publicKey.subarray(0, 2591), message, signature)).toBe(false);
    expect(mlDsaVerify(Buffer.alloc(0), message, signature)).toBe(false);
  });

  it('should throw for a seed that is not 32 bytes', () => {
    expect(() => mlDsaPrivate(crypto.randomBytes(31))).toThrow('ML-DSA-87 seed must be 32 bytes');
    expect(() => mlDsaPrivate(crypto.randomBytes(64))).toThrow('ML-DSA-87 seed must be 32 bytes');
  });
});

describe('P-384', () => {
  describe('p384Generate', () => {
    it('should return a 48-byte scalar and a 97-byte uncompressed public point', () => {
      const generated = p384Generate();

      expect(generated.scalar.length).toBe(48);
      expect(generated.publicKey.length).toBe(97);
      expect(generated.publicKey[0]).toBe(0x04);
    });

    it('should generate a different key on each call', () => {
      const first = p384Generate();
      const second = p384Generate();

      expect(first.scalar.equals(second.scalar)).toBe(false);
      expect(first.publicKey.equals(second.publicKey)).toBe(false);
    });

    it('should return a scalar that derives the returned public point', () => {
      const generated = p384Generate();

      expect(p384PublicRaw(p384Private(generated.scalar)).equals(generated.publicKey)).toBe(true);
      expect(p384PublicRaw(generated.privateKey).equals(generated.publicKey)).toBe(true);
    });
  });

  describe('p384Private / p384PublicImport', () => {
    it('should throw for a scalar that is not 48 bytes', () => {
      expect(() => p384Private(crypto.randomBytes(47))).toThrow('P-384 scalar must be 48 bytes');
      expect(() => p384Private(crypto.randomBytes(32))).toThrow('P-384 scalar must be 48 bytes');
    });

    it('should import a generated public point and refuse bytes that are not a point', () => {
      const { publicKey } = p384Generate();

      expect(() => p384PublicImport(publicKey)).not.toThrow();
      expect(() => p384PublicImport(Buffer.alloc(97, 0xff))).toThrow();
    });
  });

  describe('ECDH', () => {
    it('should give both sides the same shared secret', () => {
      const alice = p384Generate();
      const bob = p384Generate();

      const aliceSecret = p384Ecdh(alice.privateKey, bob.publicKey);
      const bobSecret = p384Ecdh(bob.privateKey, alice.publicKey);

      expect(aliceSecret.equals(bobSecret)).toBe(true);
      expect(aliceSecret.length).toBeGreaterThan(0);
      expect(aliceSecret.length).toBeLessThanOrEqual(48);
    });

    it('should agree when the private key is rebuilt from its scalar', () => {
      const alice = p384Generate();
      const bob = p384Generate();

      const fromHandle = p384Ecdh(alice.privateKey, bob.publicKey);
      const fromScalar = p384Ecdh(p384Private(alice.scalar), bob.publicKey);

      expect(fromScalar.equals(fromHandle)).toBe(true);
    });

    it('should give another secret with another peer', () => {
      const alice = p384Generate();
      const bob = p384Generate();
      const carol = p384Generate();

      expect(p384Ecdh(alice.privateKey, bob.publicKey).equals(p384Ecdh(alice.privateKey, carol.publicKey))).toBe(false);
    });

    it('should throw for a peer key that is not a point', () => {
      const alice = p384Generate();

      expect(() => p384Ecdh(alice.privateKey, Buffer.alloc(97, 0xff))).toThrow();
    });
  });

  describe('ECDSA with SHA-384', () => {
    const signer = p384Generate();
    const message = Buffer.from('a message to sign');

    it('should sign with a 96-byte raw signature that verifies', () => {
      const signature = ecdsaSign(signer.privateKey, message);

      expect(signature.length).toBe(96);
      expect(ecdsaVerify(signer.publicKey, message, signature)).toBe(true);
    });

    it('should sign with a private key rebuilt from its scalar', () => {
      const signature = ecdsaSign(p384Private(signer.scalar), message);

      expect(signature.length).toBe(96);
      expect(ecdsaVerify(signer.publicKey, message, signature)).toBe(true);
    });

    it('should not verify another message, a changed signature or another public key', () => {
      const signature = ecdsaSign(signer.privateKey, message);

      expect(ecdsaVerify(signer.publicKey, Buffer.from('another message'), signature)).toBe(false);
      expect(ecdsaVerify(signer.publicKey, message, flipBit(signature, 10))).toBe(false);
      expect(ecdsaVerify(signer.publicKey, message, flipBit(signature, 90))).toBe(false);
      expect(ecdsaVerify(p384Generate().publicKey, message, signature)).toBe(false);
    });

    it('should return false, not throw, for a signature of the wrong length', () => {
      const signature = ecdsaSign(signer.privateKey, message);

      expect(ecdsaVerify(signer.publicKey, message, signature.subarray(0, 95))).toBe(false);
      expect(ecdsaVerify(signer.publicKey, message, Buffer.concat([signature, Buffer.alloc(1)]))).toBe(false);
      expect(ecdsaVerify(signer.publicKey, message, Buffer.alloc(0))).toBe(false);
    });

    it('should return false, not throw, for a public key that is not a point', () => {
      const signature = ecdsaSign(signer.privateKey, message);

      expect(ecdsaVerify(Buffer.alloc(97, 0xff), message, signature)).toBe(false);
      expect(ecdsaVerify(Buffer.alloc(0), message, signature)).toBe(false);
    });
  });
});

describe('Cross-Function Integration', () => {
  describe('Complete Encryption Workflow', () => {
    it('should carry a master key to a recipient under a KEM-derived wrapping key', () => {
      // 1. Generate master key and encrypt content with it
      const masterKey = generateMasterKey();
      const fileContent = Buffer.from('Sensitive file content for the capsa');
      const encryptedFile = encryptAESRaw(fileContent, masterKey);

      // 2. Encapsulate to the recipient and wrap the master key under a derived key
      const recipientPrivateKey = mlKemPrivate(crypto.randomBytes(64));
      const { ciphertext, sharedSecret } = mlKemEncapsulate(mlKemPublicRaw(recipientPrivateKey));
      const binding = Buffer.from('context the wrap is bound to');
      const wrapIv = generateIvBytes();
      const wrapped = aesGcmEncrypt(hkdfSha256(sharedSecret, Buffer.from('salt'), binding, 32), wrapIv, binding, masterKey);

      // 3. Recipient decapsulates, derives the same key and unwraps the master key
      const recipientSecret = mlKemDecapsulate(recipientPrivateKey, ciphertext);
      const unwrapped = aesGcmDecrypt(
        hkdfSha256(recipientSecret, Buffer.from('salt'), binding, 32),
        wrapIv,
        binding,
        wrapped.ciphertext,
        wrapped.tag
      );
      expect(unwrapped?.equals(masterKey)).toBe(true);

      // 4. Recipient decrypts the content
      const decryptedFile = decryptAESRaw(encryptedFile.encryptedData, unwrapped!, encryptedFile.iv, encryptedFile.authTag);
      expect(decryptedFile.equals(fileContent)).toBe(true);
    });
  });
});
