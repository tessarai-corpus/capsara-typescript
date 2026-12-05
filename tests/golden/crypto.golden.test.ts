/// <reference types="vitest/globals" />
/**
 * Golden Unit Tests - Crypto Operations
 * Tests AES-GCM, the master key wrap, key bundle generation, capsa signatures and IV uniqueness.
 */

import * as crypto from 'crypto';
import {
  generateMasterKey,
  generateIV,
  generateIvBytes,
  encryptAES,
  decryptAESRaw,
  computeHash,
} from '../../src/internal/crypto/primitives.js';
import { signCanonicalString, verifyCanonicalString } from '../../src/internal/crypto/signatures.js';
import {
  calculateKeyFingerprint,
  checkPublicKeyBundle,
  generateKeyBundle,
  loadPrivateKeyBundle,
  type GeneratedKeyBundle,
  type LoadedPrivateKeyBundle,
} from '../../src/internal/crypto/key-generator.js';
import {
  decapsulate,
  deriveWrapKey,
  encapsulate,
  unwrapMasterKey,
  wrapBinding,
  wrapMasterKey,
} from '../../src/internal/crypto/suite.js';
import type { AESEncryptionResult, CapsaSignature } from '../../src/internal/types.js';
import { testKeyBundle } from '../fixtures/key-bundles.js';

const CAPSA_ID = 'capsa_AAAAAAAAAAAAAAAAAAAAAA';
const PARTY_ID = 'party_recipient';

const keyBundle = testKeyBundle(0);
const keyBundle2 = testKeyBundle(1);
const loaded = loadPrivateKeyBundle(keyBundle.privateKeyBundle);
const loaded2 = loadPrivateKeyBundle(keyBundle2.privateKeyBundle);

/** A minimal canonical string for signature tests */
function buildTestCanonicalString(): string {
  return [CAPSA_ID, '3.0.0', '100', 'CAPSARA-PQ1', 'creator_1', keyBundle.publicKeyFingerprint, `mk:${'ab'.repeat(32)}`].join('|');
}

/** Decrypts the base64url result of encryptAES. */
function decrypt(encrypted: AESEncryptionResult, key: Buffer): Buffer {
  return decryptAESRaw(
    Buffer.from(encrypted.encryptedData, 'base64url'),
    key,
    Buffer.from(encrypted.iv, 'base64url'),
    Buffer.from(encrypted.authTag, 'base64url')
  );
}

/** The two decoded signatures of a `signatures` array. */
function decode(signatures: CapsaSignature[]): { mlDsa: Buffer; ecdsa: Buffer } {
  return {
    mlDsa: Buffer.from(signatures[0]!.signature, 'base64url'),
    ecdsa: Buffer.from(signatures[1]!.signature, 'base64url'),
  };
}

/** Wraps a master key for the holder of a key bundle, as a keychain entry carries it. */
function wrapFor(recipient: LoadedPrivateKeyBundle, masterKey: Buffer): { kemCiphertext: Buffer; iv: Buffer; encryptedKey: Buffer } {
  const { kemCiphertext, sharedSecret } = encapsulate(recipient.publicKeys);
  const binding = wrapBinding(CAPSA_ID, PARTY_ID, recipient.fingerprint);
  const iv = generateIvBytes();
  return { kemCiphertext, iv, encryptedKey: wrapMasterKey(deriveWrapKey(sharedSecret, binding), iv, binding, masterKey) };
}

/** Unwraps a master key with a private key bundle; null when the wrap was not made for it. */
function unwrapWith(
  recipient: LoadedPrivateKeyBundle,
  wrapped: { kemCiphertext: Buffer; iv: Buffer; encryptedKey: Buffer }
): Buffer | null {
  const sharedSecret = decapsulate(recipient.keys.mlKemSeed, recipient.keys.ecdhScalar, recipient.publicKeys.ecdh, wrapped.kemCiphertext);
  const binding = wrapBinding(CAPSA_ID, PARTY_ID, recipient.fingerprint);
  return unwrapMasterKey(deriveWrapKey(sharedSecret, binding), wrapped.iv, binding, wrapped.encryptedKey);
}

describe('Golden: AES-GCM', () => {
  it('should roundtrip encrypt/decrypt', () => {
    const key = generateMasterKey();
    const plaintext = Buffer.from('Hello, golden tests!');

    const encrypted = encryptAES(plaintext, key);
    const decrypted = decrypt(encrypted, key);

    expect(decrypted.equals(plaintext)).toBe(true);
  });

  it('should fail decryption with wrong key', () => {
    const key1 = generateMasterKey();
    const key2 = generateMasterKey();

    const encrypted = encryptAES(Buffer.from('secret'), key1);

    expect(() => decrypt(encrypted, key2)).toThrow();
  });

  it('should fail decryption with wrong IV', () => {
    const key = generateMasterKey();

    const encrypted = encryptAES(Buffer.from('secret'), key);
    const wrongIV = crypto.randomBytes(12).toString('base64url');

    expect(() => decrypt({ ...encrypted, iv: wrongIV }, key)).toThrow();
  });

  it('should fail decryption with wrong auth tag', () => {
    const key = generateMasterKey();

    const encrypted = encryptAES(Buffer.from('secret'), key);
    const wrongTag = crypto.randomBytes(16).toString('base64url');

    expect(() => decrypt({ ...encrypted, authTag: wrongTag }, key)).toThrow();
  });

  it('should fail with tampered ciphertext', () => {
    const key = generateMasterKey();

    const encrypted = encryptAES(Buffer.from('secret data'), key);
    // Tamper with the base64url-encoded ciphertext
    const tamperedBuffer = Buffer.from(encrypted.encryptedData, 'base64url');
    tamperedBuffer[0] = (tamperedBuffer[0]! ^ 0xff);
    const tampered = tamperedBuffer.toString('base64url');

    expect(() => decrypt({ ...encrypted, encryptedData: tampered }, key)).toThrow();
  });
});

describe('Golden: Master Key Wrap', () => {
  it('should roundtrip wrap/unwrap master key', () => {
    const masterKey = generateMasterKey();

    const wrapped = wrapFor(loaded, masterKey);
    const unwrapped = unwrapWith(loaded, wrapped);

    expect(unwrapped?.equals(masterKey)).toBe(true);
  });

  it('should fail to unwrap with the wrong private key bundle', () => {
    const masterKey = generateMasterKey();
    const wrapped = wrapFor(loaded, masterKey);

    expect(unwrapWith(loaded2, wrapped)).toBeNull();
  });

  it('should produce a 48-byte encrypted key and a 1665-byte KEM ciphertext', () => {
    const wrapped = wrapFor(loaded, generateMasterKey());

    // base64url-encoded 48 bytes = 64 chars
    expect(wrapped.encryptedKey.length).toBe(48);
    expect(wrapped.encryptedKey.toString('base64url')).toHaveLength(64);
    expect(wrapped.kemCiphertext.length).toBe(1665);
  });

  it('should produce a fresh KEM ciphertext for each wrap of the same key', () => {
    const masterKey = generateMasterKey();

    expect(wrapFor(loaded, masterKey).kemCiphertext.equals(wrapFor(loaded, masterKey).kemCiphertext)).toBe(false);
  });

  it('should hold the key bundle as a public object and a private text', () => {
    expect(keyBundle.publicKeyBundle.suite).toBe('CAPSARA-PQ1');
    expect(JSON.parse(keyBundle.privateKeyBundle)).toMatchObject({ type: 'capsara-private-key-bundle', suite: 'CAPSARA-PQ1' });
  });
});

describe('Golden: Key Generation', () => {
  let kb1: GeneratedKeyBundle;
  let kb2: GeneratedKeyBundle;

  beforeAll(async () => {
    [kb1, kb2] = await Promise.all([generateKeyBundle(), generateKeyBundle()]);
  });

  it('should generate a CAPSARA-PQ1 key bundle', () => {
    expect(kb1.suite).toBe('CAPSARA-PQ1');
    expect(kb1.publicKeyBundle.suite).toBe('CAPSARA-PQ1');
    expect(Buffer.from(kb1.publicKeyBundle.mlKem1024PublicKey, 'base64url').length).toBe(1568);
    expect(Buffer.from(kb1.publicKeyBundle.ecdhP384PublicKey, 'base64url').length).toBe(97);
    expect(Buffer.from(kb1.publicKeyBundle.mlDsa87PublicKey, 'base64url').length).toBe(2592);
    expect(Buffer.from(kb1.publicKeyBundle.ecdsaP384PublicKey, 'base64url').length).toBe(97);
    expect(kb1.privateKeyBundle).toContain('"type": "capsara-private-key-bundle"');
    expect(kb1.publicKeyFingerprint).toBeTruthy();
  });

  it('should generate SHA-256 fingerprint', () => {
    expect(kb1.publicKeyFingerprint).toMatch(/^[a-f0-9]{64}$/);
    expect(kb1.publicKeyFingerprint).toBe(calculateKeyFingerprint(kb1.publicKeyBundle));
  });

  it('should generate unique key bundles', () => {
    expect(kb1.publicKeyFingerprint).not.toBe(kb2.publicKeyFingerprint);
    expect(kb1.publicKeyBundle).not.toEqual(kb2.publicKeyBundle);
    expect(kb1.privateKeyBundle).not.toBe(kb2.privateKeyBundle);
  });

  it('should generate valid key bundle', () => {
    const result = kb1;

    // The public key bundle is valid and is the one the private key bundle derives
    expect(checkPublicKeyBundle(result.publicKeyBundle, result.publicKeyFingerprint).fingerprint).toBe(result.publicKeyFingerprint);
    const generated = loadPrivateKeyBundle(result.privateKeyBundle);
    expect(generated.fingerprint).toBe(result.publicKeyFingerprint);

    // Verify by roundtrip wrap/unwrap
    const masterKey = generateMasterKey();
    const unwrapped = unwrapWith(generated, wrapFor(generated, masterKey));
    expect(unwrapped?.equals(masterKey)).toBe(true);
  });
});

describe('Golden: Capsa Signatures', () => {
  it('should roundtrip sign/verify', () => {
    const canonical = buildTestCanonicalString();
    const signatures = signCanonicalString(canonical, loaded.keys);
    const valid = verifyCanonicalString(canonical, loaded.publicKeys, decode(signatures));
    expect(valid).toBe(true);
  });

  it('should fail verification with tampered canonical string', () => {
    const canonical = buildTestCanonicalString();
    const signatures = signCanonicalString(canonical, loaded.keys);
    const tampered = canonical + '|tampered';
    const valid = verifyCanonicalString(tampered, loaded.publicKeys, decode(signatures));
    expect(valid).toBe(false);
  });

  it('should fail verification with wrong public key bundle', () => {
    const canonical = buildTestCanonicalString();
    const signatures = signCanonicalString(canonical, loaded.keys);
    const valid = verifyCanonicalString(canonical, loaded2.publicKeys, decode(signatures));
    expect(valid).toBe(false);
  });

  it('should fail verification when either signature is tampered', () => {
    const canonical = buildTestCanonicalString();
    const { mlDsa, ecdsa } = decode(signCanonicalString(canonical, loaded.keys));
    const tamperedMlDsa = Buffer.from(mlDsa);
    tamperedMlDsa[0] = tamperedMlDsa[0]! ^ 0xff;
    const tamperedEcdsa = Buffer.from(ecdsa);
    tamperedEcdsa[0] = tamperedEcdsa[0]! ^ 0xff;

    expect(verifyCanonicalString(canonical, loaded.publicKeys, { mlDsa: tamperedMlDsa, ecdsa })).toBe(false);
    expect(verifyCanonicalString(canonical, loaded.publicKeys, { mlDsa, ecdsa: tamperedEcdsa })).toBe(false);
  });

  it('should produce one ML-DSA-87 and one ECDSA-P384-SHA384 signature, in that order', () => {
    const canonical = buildTestCanonicalString();
    const signatures = signCanonicalString(canonical, loaded.keys);
    expect(signatures.map((entry) => entry.algorithm)).toEqual(['ML-DSA-87', 'ECDSA-P384-SHA384']);
    const { mlDsa, ecdsa } = decode(signatures);
    expect(mlDsa.length).toBe(4627);
    expect(ecdsa.length).toBe(96);
  });
});

describe('Golden: IV Uniqueness', () => {
  it('should generate unique IVs across many calls', () => {
    const ivs = new Set<string>();
    for (let i = 0; i < 100; i++) {
      ivs.add(generateIV());
    }
    expect(ivs.size).toBe(100);
  });

  it('should generate base64url-encoded 12-byte (96-bit) IVs', () => {
    const iv = generateIV();
    // generateIV returns base64url string
    const ivBuffer = Buffer.from(iv, 'base64url');
    expect(ivBuffer.length).toBe(12);
  });

  it('should generate 32-byte (256-bit) master keys', () => {
    const key = generateMasterKey();
    expect(key.length).toBe(32);
  });
});

describe('Golden: SHA-256 Hash', () => {
  it('should compute the SHA-256 digest of the known inputs', () => {
    expect(computeHash(Buffer.alloc(0))).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
    expect(computeHash(Buffer.from('abc', 'utf-8'))).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  });

  it('should agree with an independent SHA-256 over text and binary data', () => {
    const inputs = [
      Buffer.from('test data'),
      Buffer.from([0x00, 0xff, 0x80, 0x7f]),
      crypto.randomBytes(1),
      crypto.randomBytes(1024 * 64 + 7),
    ];
    for (const data of inputs) {
      const independent = crypto.createHash('sha256').update(data).digest('hex');
      expect(computeHash(data)).toBe(independent);
    }
    // One changed bit gives another digest
    const data = Buffer.from('test data');
    const changed = Buffer.from(data);
    changed[0] = changed[0]! ^ 0x01;
    expect(computeHash(changed)).not.toBe(computeHash(data));
  });

  it('should produce 64-char hex string', () => {
    const hash = computeHash(Buffer.from('data'));
    expect(hash).toMatch(/^[a-f0-9]{64}$/);
  });
});
