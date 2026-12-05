/// <reference types="vitest/globals" />
/**
 * Golden Unit Tests - CapsaBuilder
 * Tests master key gen, limits enforcement, IV uniqueness, file size/count validation,
 * expiration normalization, signature generation, compression threshold, delegation keychain.
 * Tests CapsaBuilder directly with real crypto (CAPSARA-PQ1).
 */

import * as crypto from 'crypto';
import { CapsaBuilder, SERVER_LIMITS, type BuiltCapsa } from '../../src/builder/capsa-builder.js';
import { checkPublicKeyBundle } from '../../src/internal/crypto/key-generator.js';
import { verifyCanonicalString } from '../../src/internal/crypto/signatures.js';
import { SUITE_MESSAGES, entryDigest, fileDigest, textDigest } from '../../src/internal/crypto/suite.js';
import { decryptCapsa } from '../../src/internal/decryptor/capsa-decryptor.js';
import type { PartyKey, PublicKeyBundle, SystemLimits } from '../../src/types/index.js';
import { buildTestCapsa, toResponse, builderWithInternals } from '../fixtures/capsas.js';
import { OTHER_FINGERPRINT, testKeyBundle, testPartyKey } from '../fixtures/key-bundles.js';

const DEFAULT_LIMITS: SystemLimits = {
  maxFileSize: 100 * 1024 * 1024,      // 100MB
  maxFilesPerCapsa: 500,
  maxTotalSize: 500 * 1024 * 1024,     // 500MB
};

const CREATOR = 0;
const RECIPIENT = 1;
const DELEGATE = 2;

const creatorKeys = testKeyBundle(CREATOR);
const recipientKeys = testKeyBundle(RECIPIENT);
const delegateKeys = testKeyBundle(DELEGATE);

function makePartyKey(id: string, keyIndex: number, isDelegate?: string[]): PartyKey {
  return testPartyKey(id, keyIndex, isDelegate);
}

/** True when both signatures of a built capsa verify over `canonical` under the creator's bundle. */
function signedOver(built: BuiltCapsa, canonical: string): boolean {
  const [mlDsa, ecdsa] = built.capsa.signatures;
  return verifyCanonicalString(canonical, checkPublicKeyBundle(creatorKeys.publicKeyBundle).keys, {
    mlDsa: Buffer.from(mlDsa!.signature, 'base64url'),
    ecdsa: Buffer.from(ecdsa!.signature, 'base64url'),
  });
}

describe('Golden: Builder', () => {
  // The expirations in this file are fixed calendar dates, so the clock is pinned to keep them in the future.
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(new Date('2026-11-09T12:00:30.000Z'));
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('should build a version 3.0.0 capsa of the CAPSARA-PQ1 suite with a key commitment', async () => {
    const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
    builder.addRecipient('recipient_1');
    builder.expiresAt = '2027-12-31T23:59:00Z';
    builder.addFileFromBuffer(Buffer.from('test'), 'test.txt');

    const partyKeys = [makePartyKey('creator_1', CREATOR), makePartyKey('recipient_1', RECIPIENT)];
    const built = await builder.build(partyKeys);

    // The keychain should have an entry for creator
    expect(built.capsa.keychain.keys.length).toBeGreaterThanOrEqual(1);
    expect(built.capsa.version).toBe('3.0.0');
    expect(built.capsa.suite).toBe('CAPSARA-PQ1');
    expect(built.capsa.keyCommitment).toMatch(/^[a-f0-9]{64}$/);
    // Members of the earlier format are gone
    expect(built.capsa).not.toHaveProperty('signature');
    expect(built.capsa).not.toHaveProperty('deliveryPriority');
    expect(built.capsa.keychain).not.toHaveProperty('algorithm');
  });

  it('should commit to a different master key in every capsa', async () => {
    const build = async (): Promise<BuiltCapsa> => {
      const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
      builder.addRecipient('recipient_1');
      builder.expiresAt = '2027-12-31T23:59:00Z';
      builder.withSubject('same content');
      return builder.build([makePartyKey('creator_1', CREATOR), makePartyKey('recipient_1', RECIPIENT)]);
    };

    const [first, second] = [await build(), await build()];

    expect(first.capsa.keyCommitment).not.toBe(second.capsa.keyCommitment);
    expect(first.capsa.packageId).not.toBe(second.capsa.packageId);
  });

  it('should fail the build with INVALID_PUBLIC_KEY when a recipient public key bundle has a truncated key', async () => {
    // The same code, status and message in every SDK for an unusable public key bundle
    const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
    builder.addRecipient('recipient_1');
    builder.expiresAt = '2027-12-31T23:59:00Z';
    builder.addFileFromBuffer(Buffer.from('test'), 'test.txt');

    const bundle = recipientKeys.publicKeyBundle;
    const truncated: PublicKeyBundle = { ...bundle, mlKem1024PublicKey: bundle.mlKem1024PublicKey.slice(0, -4) };
    const recipient = { ...makePartyKey('recipient_1', RECIPIENT), publicKeyBundle: truncated };

    await expect(builder.build([makePartyKey('creator_1', CREATOR), recipient])).rejects.toMatchObject({
      name: 'CapsaraError',
      code: 'INVALID_PUBLIC_KEY',
      statusCode: 0,
      details: { partyId: 'recipient_1' },
      message: SUITE_MESSAGES.INVALID_PUBLIC_KEY,
    });
  });

  it('should fail the build with INVALID_PUBLIC_KEY when a recipient public key bundle is not a bundle', async () => {
    const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
    builder.addRecipient('recipient_1');
    builder.expiresAt = '2027-12-31T23:59:00Z';
    builder.addFileFromBuffer(Buffer.from('test'), 'test.txt');

    for (const notBundle of ['a key', ['a', 'b'], 42, { suite: 'CAPSARA-PQ1' }, { ...recipientKeys.publicKeyBundle, suite: 'CAPSARA-PQ2' }]) {
      const recipient = { ...makePartyKey('recipient_1', RECIPIENT), publicKeyBundle: notBundle as unknown as PublicKeyBundle };

      await expect(builder.build([makePartyKey('creator_1', CREATOR), recipient]), JSON.stringify(notBundle)).rejects.toMatchObject({
        name: 'CapsaraError',
        code: 'INVALID_PUBLIC_KEY',
        statusCode: 0,
        details: { partyId: 'recipient_1' },
        message: SUITE_MESSAGES.INVALID_PUBLIC_KEY,
      });
    }
  });

  it('should fail the build with FINGERPRINT_MISMATCH when a party record states a fingerprint its key bundle does not have', async () => {
    // The entry is labelled with the fingerprint computed from the bundle; a record that disagrees is
    // refused with the server's registration code, the same in TS, Java, .NET and Rust
    const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
    builder.addRecipient('recipient_1');
    builder.expiresAt = '2027-12-31T23:59:00Z';
    builder.addFileFromBuffer(Buffer.from('test'), 'test.txt');
    const recipient = { ...makePartyKey('recipient_1', RECIPIENT), fingerprint: OTHER_FINGERPRINT };

    const error: unknown = await builder.build([makePartyKey('creator_1', CREATOR), recipient]).catch((e: unknown) => e);

    expect(error).toMatchObject({
      name: 'CapsaraError',
      code: 'FINGERPRINT_MISMATCH',
      statusCode: 0,
      message: SUITE_MESSAGES.FINGERPRINT_MISMATCH,
    });
    expect((error as { details: unknown }).details).toEqual({ partyId: 'recipient_1' });
  });

  it('should fail the build with FINGERPRINT_MISMATCH when a party record carries another party\'s key bundle', async () => {
    const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
    builder.addRecipient('recipient_1');
    builder.expiresAt = '2027-12-31T23:59:00Z';
    builder.withSubject('swapped bundle');
    const recipient = { ...makePartyKey('recipient_1', RECIPIENT), publicKeyBundle: delegateKeys.publicKeyBundle };

    await expect(builder.build([makePartyKey('creator_1', CREATOR), recipient])).rejects.toMatchObject({
      code: 'FINGERPRINT_MISMATCH',
      statusCode: 0,
      details: { partyId: 'recipient_1' },
    });
  });

  it('should fail the build with INVALID_PRIVATE_KEY when the creator private key bundle is not a bundle', async () => {
    for (const notBundle of ['not a private key bundle', '{}', JSON.stringify(creatorKeys.publicKeyBundle)]) {
      const builder = new CapsaBuilder('creator_1', notBundle, DEFAULT_LIMITS);
      builder.addRecipient('recipient_1');
      builder.expiresAt = '2027-12-31T23:59:00Z';
      builder.withSubject('signed with nothing');

      const error: unknown = await builder
        .build([makePartyKey('creator_1', CREATOR), makePartyKey('recipient_1', RECIPIENT)])
        .catch((e: unknown) => e);

      expect(error, notBundle).toMatchObject({
        name: 'CapsaraError',
        code: 'INVALID_PRIVATE_KEY',
        statusCode: 0,
        message: SUITE_MESSAGES.INVALID_PRIVATE_KEY,
      });
      expect((error as { details: unknown }).details).toEqual({ partyId: 'creator_1' });
    }
  });

  it('should enforce max files per capsa limit', () => {
    const limits: SystemLimits = { ...DEFAULT_LIMITS, maxFilesPerCapsa: 2 };
    const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, limits);

    builder.addFileFromBuffer(Buffer.from('a'), 'a.txt');
    builder.addFileFromBuffer(Buffer.from('b'), 'b.txt');

    expect(() => builder.addFileFromBuffer(Buffer.from('c'), 'c.txt')).toThrow(
      /max: 2/
    );
  });

  it('should enforce max file size limit', () => {
    const limits: SystemLimits = { ...DEFAULT_LIMITS, maxFileSize: 10 };
    const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, limits);

    expect(() =>
      builder.addFileFromBuffer(Buffer.from('x'.repeat(20)), 'big.txt')
    ).toThrow(/exceeds maximum/);
  });

  it('should enforce max total size limit', async () => {
    const limits: SystemLimits = { ...DEFAULT_LIMITS, maxTotalSize: 50, maxFileSize: 100 };
    const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, limits);
    builder.addRecipient('recipient_1');
    builder.expiresAt = '2027-12-31T23:59:00Z';

    // Each encrypted file is as long as its content; two of 30 bytes exceed 50 bytes in total
    builder.addFileFromBuffer(Buffer.from('x'.repeat(30)), 'a.txt');
    builder.addFileFromBuffer(Buffer.from('x'.repeat(30)), 'b.txt');

    const partyKeys = [makePartyKey('creator_1', CREATOR), makePartyKey('recipient_1', RECIPIENT)];
    await expect(builder.build(partyKeys)).rejects.toThrow(/exceeds maximum/);
  });

  it('should produce unique IVs for each file within a single build', async () => {
    const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
    builder.addRecipient('recipient_1');
    builder.expiresAt = '2027-12-31T23:59:00Z';
    builder.addFileFromBuffer(Buffer.from('file1'), 'a.txt');
    builder.addFileFromBuffer(Buffer.from('file2'), 'b.txt');
    builder.addFileFromBuffer(Buffer.from('file3'), 'c.txt');

    const partyKeys = [makePartyKey('creator_1', CREATOR), makePartyKey('recipient_1', RECIPIENT)];
    const built = await builder.build(partyKeys);

    const ivs = built.capsa.files.map(f => f.iv);
    const uniqueIVs = new Set(ivs);
    expect(uniqueIVs.size).toBe(ivs.length);
  });

  it('should produce unique filename IVs for each file', async () => {
    const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
    builder.addRecipient('recipient_1');
    builder.expiresAt = '2027-12-31T23:59:00Z';
    builder.addFileFromBuffer(Buffer.from('f1'), 'a.txt');
    builder.addFileFromBuffer(Buffer.from('f2'), 'b.txt');

    const partyKeys = [makePartyKey('creator_1', CREATOR), makePartyKey('recipient_1', RECIPIENT)];
    const built = await builder.build(partyKeys);

    const filenameIVs = built.capsa.files.map(f => f.filenameIV);
    const unique = new Set(filenameIVs);
    expect(unique.size).toBe(filenameIVs.length);
  });

  it('should normalize expiration date by zeroing seconds', () => {
    const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
    builder.withExpiration(new Date('2025-12-01T10:30:45.123Z'));

    const exp = builder.expiresAt;
    expect(exp).toBeDefined();
    expect(exp!.getSeconds()).toBe(0);
    expect(exp!.getMilliseconds()).toBe(0);
  });

  it('should normalize expiration from string', () => {
    const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
    builder.withExpiration('2025-06-15T14:22:33Z');

    const exp = builder.expiresAt;
    expect(exp!.getSeconds()).toBe(0);
  });

  it('should generate an ML-DSA-87 and an ECDSA-P384-SHA384 signature, in that order', async () => {
    const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
    builder.addRecipient('recipient_1');
    builder.expiresAt = '2027-12-31T23:59:00Z';
    builder.addFileFromBuffer(Buffer.from('signed-data'), 'doc.pdf');

    const partyKeys = [makePartyKey('creator_1', CREATOR), makePartyKey('recipient_1', RECIPIENT)];
    const built = await builder.build(partyKeys);

    const signatures = built.capsa.signatures;
    expect(signatures).toHaveLength(2);
    expect(signatures.map(s => s.algorithm)).toEqual(['ML-DSA-87', 'ECDSA-P384-SHA384']);
    for (const signature of signatures) {
      expect(Object.keys(signature).sort()).toEqual(['algorithm', 'signature']);
      expect(signature.signature).toMatch(/^[A-Za-z0-9_-]+$/);
    }

    // Exact lengths of the suite: 4627 bytes, and raw r || s of 96 bytes
    expect(Buffer.from(signatures[0]!.signature, 'base64url').length).toBe(4627);
    expect(Buffer.from(signatures[1]!.signature, 'base64url').length).toBe(96);
  });

  it('should apply compression only for files above 150 byte threshold', async () => {
    const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
    builder.addRecipient('recipient_1');
    builder.expiresAt = '2027-12-31T23:59:00Z';

    // Small file (below threshold)
    builder.addFileFromBuffer(Buffer.from('tiny'), 'small.txt');
    // Larger file (above threshold) - use repetitive data that compresses well
    builder.addFileFromBuffer(Buffer.from('a'.repeat(500)), 'big.txt');

    const partyKeys = [makePartyKey('creator_1', CREATOR), makePartyKey('recipient_1', RECIPIENT)];
    const built = await builder.build(partyKeys);

    const smallFile = built.capsa.files[0]!;
    const bigFile = built.capsa.files[1]!;

    // Small file should not be compressed
    expect(smallFile.compressed).toBeUndefined();
    // Large file should be compressed
    expect(bigFile.compressed).toBe(true);
    expect(bigFile.compressionAlgorithm).toBe('gzip');
    expect(bigFile.originalSize).toBe(500);
  });

  it('should generate packageId with capsa_ prefix and 22 characters', async () => {
    const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
    builder.addRecipient('recipient_1');
    builder.expiresAt = '2027-12-31T23:59:00Z';
    builder.addFileFromBuffer(Buffer.from('data'), 'f.txt');

    const partyKeys = [makePartyKey('creator_1', CREATOR), makePartyKey('recipient_1', RECIPIENT)];
    const built = await builder.build(partyKeys);

    expect(built.capsa.packageId).toMatch(/^capsa_[A-Za-z0-9_-]{22}$/);
  });

  it('should generate fileId with file_ prefix and .enc extension', async () => {
    const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
    builder.addRecipient('recipient_1');
    builder.expiresAt = '2027-12-31T23:59:00Z';
    builder.addFileFromBuffer(Buffer.from('data'), 'f.txt');

    const partyKeys = [makePartyKey('creator_1', CREATOR), makePartyKey('recipient_1', RECIPIENT)];
    const built = await builder.build(partyKeys);

    expect(built.capsa.files[0]!.fileId).toMatch(/^file_.*\.enc$/);
  });

  it('should encrypt subject, body, and structured data', async () => {
    const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
    builder.addRecipient('recipient_1');
    builder.expiresAt = '2027-12-31T23:59:00Z';
    builder.withSubject('Test Subject');
    builder.withBody('Test Body');
    builder.withStructured('claimId', 'CLM-123');
    builder.addFileFromBuffer(Buffer.from('data'), 'f.txt');

    const partyKeys = [makePartyKey('creator_1', CREATOR), makePartyKey('recipient_1', RECIPIENT)];
    const built = await builder.build(partyKeys);

    expect(built.capsa.encryptedSubject).toBeTruthy();
    expect(built.capsa.subjectIV).toBeTruthy();
    expect(built.capsa.subjectAuthTag).toBeTruthy();
    expect(built.capsa.encryptedBody).toBeTruthy();
    expect(built.capsa.bodyIV).toBeTruthy();
    expect(built.capsa.bodyAuthTag).toBeTruthy();
    expect(built.capsa.encryptedStructured).toBeTruthy();
    expect(built.capsa.structuredIV).toBeTruthy();
    expect(built.capsa.structuredAuthTag).toBeTruthy();
  });

  it('should not include encrypted fields when not set', async () => {
    const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
    builder.addRecipient('recipient_1');
    builder.expiresAt = '2027-12-31T23:59:00Z';
    builder.addFileFromBuffer(Buffer.from('data'), 'f.txt');

    const partyKeys = [makePartyKey('creator_1', CREATOR), makePartyKey('recipient_1', RECIPIENT)];
    const built = await builder.build(partyKeys);

    expect(built.capsa.encryptedSubject).toBeUndefined();
    expect(built.capsa.encryptedBody).toBeUndefined();
    expect(built.capsa.encryptedStructured).toBeUndefined();
  });

  it('should omit an empty subject: none of its three members exists', async () => {
    const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
    builder.addRecipient('recipient_1');
    builder.expiresAt = '2027-12-31T23:59:00Z';
    builder.withSubject('');
    builder.withBody('a body');

    const built = await builder.build([makePartyKey('creator_1', CREATOR), makePartyKey('recipient_1', RECIPIENT)]);
    const upload = JSON.parse(JSON.stringify(built.capsa)) as Record<string, unknown>;

    expect(upload).not.toHaveProperty('encryptedSubject');
    expect(upload).not.toHaveProperty('subjectIV');
    expect(upload).not.toHaveProperty('subjectAuthTag');
    expect(upload).toHaveProperty('encryptedBody');
  });

  it('should create keychain entries for creator and recipients', async () => {
    const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
    builder.expiresAt = '2027-12-31T23:59:00Z';
    builder.addRecipient('recipient_1');
    builder.addFileFromBuffer(Buffer.from('data'), 'f.txt');

    const partyKeys = [
      makePartyKey('creator_1', CREATOR),
      makePartyKey('recipient_1', RECIPIENT),
    ];
    const built = await builder.build(partyKeys);

    const keys = built.capsa.keychain.keys;
    expect(keys.length).toBe(2);

    const creatorEntry = keys.find(k => k.party === 'creator_1');
    const recipientEntry = keys.find(k => k.party === 'recipient_1');

    expect(creatorEntry).toBeDefined();
    expect(recipientEntry).toBeDefined();
    // Both carry a wrapped key (48 bytes), a KEM ciphertext (1665 bytes), a 12-byte IV, a 16-byte
    // salt and the fingerprint of the bundle the key was wrapped for
    for (const entry of [creatorEntry!, recipientEntry!]) {
      expect(entry.encryptedKey).toHaveLength(64);
      expect(entry.kemCiphertext).toHaveLength(2220);
      expect(entry.iv).toHaveLength(16);
      expect(entry.salt).toHaveLength(22);
      expect(Buffer.from(entry.encryptedKey, 'base64url').length).toBe(48);
      expect(Buffer.from(entry.kemCiphertext, 'base64url').length).toBe(1665);
      expect(Buffer.from(entry.salt, 'base64url').length).toBe(16);
    }
    expect(creatorEntry!.fingerprint).toBe(creatorKeys.publicKeyFingerprint);
    expect(recipientEntry!.fingerprint).toBe(recipientKeys.publicKeyFingerprint);
    expect(creatorEntry!.salt).not.toBe(recipientEntry!.salt);
    expect(creatorEntry!.kemCiphertext).not.toBe(recipientEntry!.kemCiphertext);
    expect(creatorEntry!.encryptedKey).not.toBe(recipientEntry!.encryptedKey);
  });

  it('should return recipientKeyFingerprints that mirror the keychain in order', async () => {
    const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
    builder.expiresAt = '2027-12-31T23:59:00Z';
    builder.addRecipient('recipient_1');
    builder.withSubject('fingerprints');

    const built = await builder.build([
      makePartyKey('creator_1', CREATOR),
      makePartyKey('recipient_1', RECIPIENT),
      makePartyKey('delegate_1', DELEGATE, ['recipient_1']),
    ]);

    expect(built.recipientKeyFingerprints).toEqual([
      { party: 'creator_1', fingerprint: creatorKeys.publicKeyFingerprint },
      { party: 'recipient_1', fingerprint: recipientKeys.publicKeyFingerprint },
      { party: 'delegate_1', fingerprint: delegateKeys.publicKeyFingerprint },
    ]);
    expect(built.recipientKeyFingerprints.map(r => r.party)).toEqual(built.capsa.keychain.keys.map(k => k.party));
  });

  it('should handle delegation: delegate with key and actingFor exactly the principal', async () => {
    const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
    builder.expiresAt = '2027-12-31T23:59:00Z';
    builder.addRecipient('recipient_1');
    builder.addFileFromBuffer(Buffer.from('data'), 'f.txt');

    // Delegate acts for recipient_1 and for a party not on this capsa
    const partyKeys = [
      makePartyKey('creator_1', CREATOR),
      { ...makePartyKey('recipient_1', RECIPIENT) },
      makePartyKey('delegate_1', DELEGATE, ['other_principal', 'recipient_1']),
    ];
    const built = await builder.build(partyKeys);

    const keys = built.capsa.keychain.keys;
    const delegateEntry = keys.find(k => k.party === 'delegate_1');

    expect(delegateEntry).toBeDefined();
    expect(delegateEntry!.encryptedKey).toHaveLength(64);
    expect(delegateEntry!.kemCiphertext).toHaveLength(2220);
    expect(delegateEntry!.fingerprint).toBe(delegateKeys.publicKeyFingerprint);
    expect(delegateEntry!.permissions).toEqual(['delegate']);
    expect(delegateEntry!.actingFor).toEqual(['recipient_1']);
  });

  it('should write one actingFor value for a delegate whose record names the recipient twice', async () => {
    const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
    builder.expiresAt = '2027-12-31T23:59:00Z';
    builder.addRecipient('recipient_1');
    builder.withSubject('repeated delegate record');

    const built = await builder.build([
      makePartyKey('creator_1', CREATOR),
      makePartyKey('recipient_1', RECIPIENT),
      makePartyKey('delegate_1', DELEGATE, ['recipient_1', 'recipient_1']),
    ]);

    expect(built.capsa.keychain.keys.find(k => k.party === 'delegate_1')?.actingFor).toEqual(['recipient_1']);
  });

  it('should take a second recipient', () => {
    const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
    builder.addRecipient('recipient_1').addRecipient('recipient_2');

    expect(builder.getRecipientIds()).toEqual(['recipient_1', 'recipient_2']);
  });

  it('should reject build with no recipient', async () => {
    const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
    // Deliberately no addRecipient()
    builder.expiresAt = '2027-12-31T23:59:00Z';
    builder.addFileFromBuffer(Buffer.from('data'), 'f.txt');

    await expect(builder.build([makePartyKey('creator_1', CREATOR)])).rejects.toThrow(
      /no recipient/
    );
  });

  it('should support fluent API chaining', () => {
    const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
    const result = builder
      .addRecipient('r1')
      .withSubject('subj')
      .withBody('body')
      .withStructured('key', 'value')
      .withExpiration(new Date());

    expect(result).toBe(builder);
  });

  it('should set file-level expiration with seconds zeroed', async () => {
    const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
    builder.addRecipient('recipient_1');
    builder.expiresAt = '2027-12-31T23:59:00Z';
    builder.addFile({
      buffer: Buffer.from('data'),
      filename: 'f.txt',
      expiresAt: new Date('2027-06-01T10:30:45Z'),
    });

    const partyKeys = [makePartyKey('creator_1', CREATOR), makePartyKey('recipient_1', RECIPIENT)];
    const built = await builder.build(partyKeys);

    const fileExp = built.capsa.files[0]!.expiresAt;
    expect(fileExp).toBeDefined();
    // Seconds should be zeroed
    expect(fileExp).toMatch(/:00\.000Z$/);
  });

  it('should reject a file expiring after the capsa', async () => {
    const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
    builder.addRecipient('recipient_1');
    builder.expiresAt = '2027-06-30T12:00:00Z';
    builder.addFile({
      buffer: Buffer.from('data'),
      filename: 'outlives.txt',
      expiresAt: new Date('2027-07-01T12:00:00Z'),
    });

    const partyKeys = [makePartyKey('creator_1', CREATOR), makePartyKey('recipient_1', RECIPIENT)];
    await expect(builder.build(partyKeys)).rejects.toThrow(
      /outlives\.txt.*after the capsa expires/s
    );
  });

  it('should accept a file expiring with the capsa', async () => {
    const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
    builder.addRecipient('recipient_1');
    builder.expiresAt = '2027-06-30T12:00:00Z';
    builder.addFile({
      buffer: Buffer.from('data'),
      filename: 'same.txt',
      expiresAt: new Date('2027-06-30T12:00:00Z'),
    });

    const partyKeys = [makePartyKey('creator_1', CREATOR), makePartyKey('recipient_1', RECIPIENT)];
    const built = await builder.build(partyKeys);

    expect(built.capsa.files[0]!.expiresAt).toBe('2027-06-30T12:00:00.000Z');
  });

  it('should require file input to have path or buffer', () => {
    const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);

    expect(() => builder.addFile({ filename: 'no-data.txt' })).toThrow(
      /path or buffer/
    );
  });

  it('should refuse an empty file name at addFile with VALIDATION_ERROR', () => {
    const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);

    expect(() => builder.addFileFromBuffer(Buffer.from('data'), '')).toThrow(
      expect.objectContaining({ name: 'CapsaraError', code: 'VALIDATION_ERROR', statusCode: 0 })
    );
  });

  it('should refuse a transform that contains a space at addFile with VALIDATION_ERROR', () => {
    const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);

    expect(() => builder.addFile({ buffer: Buffer.from('data'), filename: 'f.txt', transform: 'https://example.com/a b' })).toThrow(
      expect.objectContaining({
        name: 'CapsaraError',
        code: 'VALIDATION_ERROR',
        statusCode: 0,
        message: 'Transform must contain only printable ASCII characters and no spaces. Percent-encode any other character.',
      })
    );
    expect(() => builder.addFile({ buffer: Buffer.from('data'), filename: 'f.txt', transform: 'https://example.com/a%20b' })).not.toThrow();
  });

  it('should set SHA-256 hash algorithm on files', async () => {
    const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
    builder.addRecipient('recipient_1');
    builder.expiresAt = '2027-12-31T23:59:00Z';
    builder.addFileFromBuffer(Buffer.from('test'), 'test.txt');

    const partyKeys = [makePartyKey('creator_1', CREATOR), makePartyKey('recipient_1', RECIPIENT)];
    const built = await builder.build(partyKeys);

    expect(built.capsa.files[0]!.hashAlgorithm).toBe('SHA-256');
  });

  it('should produce hex SHA-256 hash of the encrypted blob for each file', async () => {
    const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
    builder.addRecipient('recipient_1');
    builder.expiresAt = '2027-12-31T23:59:00Z';
    builder.addFileFromBuffer(Buffer.from('hashme'), 'test.txt');

    const partyKeys = [makePartyKey('creator_1', CREATOR), makePartyKey('recipient_1', RECIPIENT)];
    const built = await builder.build(partyKeys);

    const hash = built.capsa.files[0]!.hash;
    expect(hash).toMatch(/^[a-f0-9]{64}$/);
    expect(hash).toBe(crypto.createHash('sha256').update(built.files[0]!.data).digest('hex'));
    expect(built.capsa.files[0]!.size).toBe(built.files[0]!.data.length);
  });

  describe('media types are normalized before they are signed', () => {
    async function mimetypeOf(stated: string): Promise<string> {
      const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
      builder.addRecipient('recipient_1');
      builder.expiresAt = '2027-12-31T23:59:00Z';
      builder.addFileFromBuffer(Buffer.from('data'), 'f.txt', stated);
      const built = await builder.build([makePartyKey('creator_1', CREATOR), makePartyKey('recipient_1', RECIPIENT)]);
      return built.capsa.files[0]!.mimetype;
    }

    it('should drop parameters, trim spaces and tabs, and lowercase the type', async () => {
      expect(await mimetypeOf('Text/Plain; charset=UTF-8')).toBe('text/plain');
      expect(await mimetypeOf(' \tApplication/PDF \t')).toBe('application/pdf');
      expect(await mimetypeOf('application/vnd.api+json')).toBe('application/vnd.api+json');
    });

    it('should fail the build with INVALID_MIMETYPE for a media type that cannot be normalized', async () => {
      for (const stated of ['plain', 'text/plain/extra', 'text plain', 'text/pläin']) {
        await expect(mimetypeOf(stated), stated).rejects.toMatchObject({
          name: 'CapsaraError',
          code: 'BUILD_FAILED',
          statusCode: 0,
          details: { reason: 'INVALID_MIMETYPE' },
        });
      }
    });
  });

  // ==========================================================================
  // Defense-in-Depth: Server-Aligned Pre-Flight Validations
  // ==========================================================================

  describe('keychain size limit (server: max 100 keychain entries)', () => {
    it('should reject a keychain over the limit (creator + recipient + 99 delegates)', async () => {
      const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
      builder.expiresAt = '2027-12-31T23:59:00Z';
      builder.addRecipient('recipient_1');
      builder.addFileFromBuffer(Buffer.from('data'), 'f.txt');

      const delegates = Array.from({ length: 99 }, (_, i) =>
        makePartyKey(`delegate_${i}`, DELEGATE, ['recipient_1'])
      );
      const partyKeys = [
        makePartyKey('creator_1', CREATOR),
        makePartyKey('recipient_1', RECIPIENT),
        ...delegates,
      ];

      await expect(builder.build(partyKeys)).rejects.toThrow(/exceeding the server limit of 100/);
    });
  });

  describe('encrypted field size limits (server-aligned)', () => {
    it('should reject encrypted subject exceeding 64KB', async () => {
      const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
      builder.addRecipient('recipient_1');
      builder.expiresAt = '2027-12-31T23:59:00Z';
      builder.addFileFromBuffer(Buffer.from('data'), 'f.txt');

      // 64KB of text + base64url overhead will exceed server's 65536 char limit
      builder.withSubject('x'.repeat(60_000));

      const partyKeys = [makePartyKey('creator_1', CREATOR), makePartyKey('recipient_1', RECIPIENT)];
      await expect(builder.build(partyKeys)).rejects.toThrow(/subject.*exceeds server limit/i);
    });

    it('should accept subject within 64KB limit', async () => {
      const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
      builder.addRecipient('recipient_1');
      builder.expiresAt = '2027-12-31T23:59:00Z';
      builder.addFileFromBuffer(Buffer.from('data'), 'f.txt');

      // Small subject well within limit
      builder.withSubject('Normal subject line');

      const partyKeys = [makePartyKey('creator_1', CREATOR), makePartyKey('recipient_1', RECIPIENT)];
      const built = await builder.build(partyKeys);
      expect(built.capsa.encryptedSubject).toBeTruthy();
    });

    it('should reject encrypted body exceeding 1MB', async () => {
      const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
      builder.addRecipient('recipient_1');
      builder.expiresAt = '2027-12-31T23:59:00Z';
      builder.addFileFromBuffer(Buffer.from('data'), 'f.txt');

      // A body this long cannot be carried: the capsa JSON is over its own limit first
      builder.withBody('x'.repeat(900_000));

      const partyKeys = [makePartyKey('creator_1', CREATOR), makePartyKey('recipient_1', RECIPIENT)];
      await expect(builder.build(partyKeys)).rejects.toMatchObject({
        code: 'FIELD_TOO_LARGE',
        statusCode: 0,
        details: { reason: 'CAPSA_JSON_TOO_LARGE' },
      });
    });

    it('should reject encrypted structured data exceeding 1MB', async () => {
      const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
      builder.addRecipient('recipient_1');
      builder.expiresAt = '2027-12-31T23:59:00Z';
      builder.addFileFromBuffer(Buffer.from('data'), 'f.txt');

      // Build a large structured object
      const bigValue = 'x'.repeat(900_000);
      builder.withStructured('bigField', bigValue);

      const partyKeys = [makePartyKey('creator_1', CREATOR), makePartyKey('recipient_1', RECIPIENT)];
      await expect(builder.build(partyKeys)).rejects.toMatchObject({
        code: 'FIELD_TOO_LARGE',
        statusCode: 0,
        details: { reason: 'CAPSA_JSON_TOO_LARGE' },
      });
    });
  });

  describe('metadata field size limits (server-aligned)', () => {
    it('should reject metadata label exceeding 512 chars', async () => {
      const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
      builder.addRecipient('recipient_1');
      builder.expiresAt = '2027-12-31T23:59:00Z';
      builder.addFileFromBuffer(Buffer.from('data'), 'f.txt');
      builder.metadata.label = 'x'.repeat(513);

      const partyKeys = [makePartyKey('creator_1', CREATOR), makePartyKey('recipient_1', RECIPIENT)];
      await expect(builder.build(partyKeys)).rejects.toThrow(/label.*512/);
    });

    it('should reject more than 100 tags', async () => {
      const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
      builder.addRecipient('recipient_1');
      builder.expiresAt = '2027-12-31T23:59:00Z';
      builder.addFileFromBuffer(Buffer.from('data'), 'f.txt');
      builder.metadata.tags = Array.from({ length: 101 }, (_, i) => `tag_${i}`);

      const partyKeys = [makePartyKey('creator_1', CREATOR), makePartyKey('recipient_1', RECIPIENT)];
      await expect(builder.build(partyKeys)).rejects.toThrow(/tags count.*100/);
    });

    it('should reject individual tag exceeding 100 chars', async () => {
      const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
      builder.addRecipient('recipient_1');
      builder.expiresAt = '2027-12-31T23:59:00Z';
      builder.addFileFromBuffer(Buffer.from('data'), 'f.txt');
      builder.metadata.tags = ['x'.repeat(101)];

      const partyKeys = [makePartyKey('creator_1', CREATOR), makePartyKey('recipient_1', RECIPIENT)];
      await expect(builder.build(partyKeys)).rejects.toThrow(/tag.*100 chars/);
    });

    it('should reject metadata notes exceeding 10KB', async () => {
      const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
      builder.addRecipient('recipient_1');
      builder.expiresAt = '2027-12-31T23:59:00Z';
      builder.addFileFromBuffer(Buffer.from('data'), 'f.txt');
      builder.metadata.notes = 'x'.repeat(10_241);

      const partyKeys = [makePartyKey('creator_1', CREATOR), makePartyKey('recipient_1', RECIPIENT)];
      await expect(builder.build(partyKeys)).rejects.toThrow(/notes.*10240/);
    });

    it('should reject more than 50 related packages', async () => {
      const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
      builder.addRecipient('recipient_1');
      builder.expiresAt = '2027-12-31T23:59:00Z';
      builder.addFileFromBuffer(Buffer.from('data'), 'f.txt');
      builder.metadata.relatedPackages = Array.from({ length: 51 }, (_, i) => `capsa_${String(i).padStart(22, '0')}`);

      const partyKeys = [makePartyKey('creator_1', CREATOR), makePartyKey('recipient_1', RECIPIENT)];
      await expect(builder.build(partyKeys)).rejects.toThrow(/related packages.*50/i);
    });

    it('should refuse a related package that is not a capsa ID with VALIDATION_ERROR', async () => {
      const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
      builder.addRecipient('recipient_1');
      builder.expiresAt = '2027-12-31T23:59:00Z';
      builder.addFileFromBuffer(Buffer.from('data'), 'f.txt');
      builder.metadata.relatedPackages = [`capsa_${'0'.repeat(22)}`, 'pkg_abc123'];

      const partyKeys = [makePartyKey('creator_1', CREATOR), makePartyKey('recipient_1', RECIPIENT)];
      await expect(builder.build(partyKeys)).rejects.toMatchObject({
        name: 'CapsaraError',
        code: 'VALIDATION_ERROR',
        statusCode: 0,
        message: 'Related package reference "pkg_abc123" is not a capsa ID.',
      });
    });

    it('should accept related packages that are capsa IDs', async () => {
      const related = [`capsa_${'0'.repeat(22)}`, `capsa_${'Z'.repeat(20)}_-`];
      const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
      builder.addRecipient('recipient_1');
      builder.expiresAt = '2027-12-31T23:59:00Z';
      builder.addFileFromBuffer(Buffer.from('data'), 'f.txt');
      builder.metadata.relatedPackages = related;

      const built = await builder.build([makePartyKey('creator_1', CREATOR), makePartyKey('recipient_1', RECIPIENT)]);

      expect(built.capsa.metadata?.relatedPackages).toEqual(related);
    });
  });

  describe('duplicate IV detection (defense-in-depth)', () => {
    it('should produce globally unique IVs across all fields in a build', async () => {
      const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
      builder.expiresAt = '2027-12-31T23:59:00Z';
      builder.withSubject('test');
      builder.withBody('test body');
      builder.withStructured('key', 'val');
      builder.addRecipient('recipient_1');
      builder.addFileFromBuffer(Buffer.from('file1'), 'a.txt');
      builder.addFileFromBuffer(Buffer.from('file2'), 'b.txt');

      const partyKeys = [
        makePartyKey('creator_1', CREATOR),
        makePartyKey('recipient_1', RECIPIENT),
      ];
      const built = await builder.build(partyKeys);

      // Collect ALL IVs from the built capsa
      const allIVs: string[] = [];
      if (built.capsa.subjectIV) allIVs.push(built.capsa.subjectIV);
      if (built.capsa.bodyIV) allIVs.push(built.capsa.bodyIV);
      if (built.capsa.structuredIV) allIVs.push(built.capsa.structuredIV);
      for (const key of built.capsa.keychain.keys) {
        if (key.iv) allIVs.push(key.iv);
      }
      for (const file of built.capsa.files) {
        allIVs.push(file.iv);
        allIVs.push(file.filenameIV);
      }

      // All IVs must be globally unique
      const unique = new Set(allIVs);
      expect(unique.size).toBe(allIVs.length);
      // 2 files * 2 IVs (content + filename) + 3 metadata (subject, body, structured) + 2 keychain = 9 IVs
      expect(allIVs.length).toBeGreaterThanOrEqual(9);
    });

    it('should fail the build with DUPLICATE_IV when the IV allocator returns the same IV twice', async () => {
      const builder = builderWithInternals('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS, {
        allocateIv: () => Buffer.alloc(12, 0x2a),
      });
      builder.expiresAt = '2027-12-31T23:59:00Z';
      builder.addRecipient('recipient_1');
      builder.withSubject('test');
      builder.addFileFromBuffer(Buffer.from('file1'), 'a.txt');

      const error: unknown = await builder
        .build([makePartyKey('creator_1', CREATOR), makePartyKey('recipient_1', RECIPIENT)])
        .catch((e: unknown) => e);

      expect(error).toMatchObject({ name: 'CapsaraError', code: 'BUILD_FAILED', statusCode: 0 });
      expect((error as { details: unknown }).details).toEqual({ reason: 'DUPLICATE_IV' });
    });

    it('should fail the build with DUPLICATE_IV when only two keychain entries share an IV', async () => {
      // One file and no text: content IV, filename IV, creator entry IV, recipient entry IV
      let calls = 0;
      const builder = builderWithInternals('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS, {
        allocateIv: () => {
          calls++;
          return calls >= 3 ? Buffer.alloc(12, 0x33) : crypto.randomBytes(12);
        },
      });
      builder.expiresAt = '2027-12-31T23:59:00Z';
      builder.addRecipient('recipient_1');
      builder.addFileFromBuffer(Buffer.from('file1'), 'a.txt');

      await expect(builder.build([makePartyKey('creator_1', CREATOR), makePartyKey('recipient_1', RECIPIENT)]))
        .rejects.toMatchObject({ code: 'BUILD_FAILED', details: { reason: 'DUPLICATE_IV' } });
      expect(calls).toBe(4);
    });
  });

  describe('party ID validation', () => {
    it('should reject empty party ID', () => {
      const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
      expect(() => builder.addRecipient('')).toThrow(/empty/i);
    });

    it('should reject party ID exceeding 100 chars', () => {
      const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
      const longId = 'x'.repeat(101);
      expect(() => builder.addRecipient(longId)).toThrow(/100/);
    });
  });

  describe('no-content guard', () => {
    it('should reject build with no files, no subject, no body and no structured data as NO_CONTENT', async () => {
      const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
      builder.expiresAt = '2027-12-31T23:59:00Z';
      builder.addRecipient('recipient_1');

      const partyKeys = [
        makePartyKey('creator_1', CREATOR),
        makePartyKey('recipient_1', RECIPIENT),
      ];
      await expect(builder.build(partyKeys)).rejects.toMatchObject({ code: 'NO_CONTENT', statusCode: 0 });
    });

    it('should allow build with only structured data', async () => {
      const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
      builder.expiresAt = '2027-12-31T23:59:00Z';
      builder.addRecipient('recipient_1');
      builder.withStructured('key', 'val');

      const partyKeys = [
        makePartyKey('creator_1', CREATOR),
        makePartyKey('recipient_1', RECIPIENT),
      ];
      const built = await builder.build(partyKeys);
      expect(built.capsa.encryptedStructured).toBeTruthy();
      expect(built.capsa.encryptedSubject).toBeUndefined();
    });

    it('should allow build with only subject (no files)', async () => {
      const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
      builder.expiresAt = '2027-12-31T23:59:00Z';
      builder.addRecipient('recipient_1');
      builder.withSubject('Just a message');

      const partyKeys = [
        makePartyKey('creator_1', CREATOR),
        makePartyKey('recipient_1', RECIPIENT),
      ];
      const built = await builder.build(partyKeys);
      expect(built.capsa.encryptedSubject).toBeDefined();
      expect(built.files).toHaveLength(0);
    });
  });

  describe('encrypted filename length limit', () => {
    it('should reject filename that produces encrypted output exceeding 2048 chars', async () => {
      const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
      builder.addRecipient('recipient_1');
      builder.expiresAt = '2027-12-31T23:59:00Z';
      // 1540 + 4 (.txt) = 1544 bytes → AES-GCM → 1544 bytes → base64url → 2059 chars > 2048
      const longFilename = 'a'.repeat(1540) + '.txt';
      builder.addFileFromBuffer(Buffer.from('data'), longFilename);

      const partyKeys = [makePartyKey('creator_1', CREATOR), makePartyKey('recipient_1', RECIPIENT)];
      await expect(builder.build(partyKeys)).rejects.toThrow(/encrypted filename.*2048|2,048/i);
    });
  });

  describe('a capsa at the file count limit', () => {
    it('builds a real 500-file capsa with the real signer, under the JSON part limit', async () => {
      const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
      builder.addRecipient('recipient_1');
      builder.expiresAt = '2027-12-31T23:59:00Z';
      for (let i = 0; i < 500; i++) {
        builder.addFileFromBuffer(Buffer.from('x'), `f${i}.bin`);
      }
      expect(builder.getFileCount()).toBe(500);

      const built = await builder.build([makePartyKey('creator_1', CREATOR), makePartyKey('recipient_1', RECIPIENT)]);

      expect(built.files).toHaveLength(500);
      expect(built.capsa.signatures).toHaveLength(2);
      // The signatures have a fixed size however many files are signed
      expect(Buffer.from(built.capsa.signatures[0]!.signature, 'base64url').length).toBe(4627);
      expect(Buffer.from(built.capsa.signatures[1]!.signature, 'base64url').length).toBe(96);
      expect(Buffer.byteLength(JSON.stringify(built.capsa))).toBeLessThanOrEqual(SERVER_LIMITS.MAX_JSON_FIELD);
    });
  });

  describe('SERVER_LIMITS constants match server Zod schema', () => {
    it('should have correct limit values', () => {
      expect(SERVER_LIMITS.MAX_KEYCHAIN_KEYS).toBe(100);
      expect(SERVER_LIMITS.MAX_ENCRYPTED_SUBJECT).toBe(65_536);
      expect(SERVER_LIMITS.MAX_ENCRYPTED_BODY).toBe(1_048_576);
      expect(SERVER_LIMITS.MAX_ENCRYPTED_STRUCTURED).toBe(1_048_576);
      expect(SERVER_LIMITS.MAX_METADATA_LABEL).toBe(512);
      expect(SERVER_LIMITS.MAX_METADATA_TAGS).toBe(100);
      expect(SERVER_LIMITS.MAX_TAG_LENGTH).toBe(100);
      expect(SERVER_LIMITS.MAX_METADATA_NOTES).toBe(10_240);
      expect(SERVER_LIMITS.MAX_RELATED_PACKAGES).toBe(50);
      expect(SERVER_LIMITS.MAX_PARTY_ID_LENGTH).toBe(100);
      expect(SERVER_LIMITS.MAX_ENCRYPTED_FILENAME).toBe(2_048);
      expect(SERVER_LIMITS).not.toHaveProperty('MAX_SIGNATURE_PAYLOAD');
      expect(SERVER_LIMITS).not.toHaveProperty('MAX_ACTING_FOR');
    });
  });

  describe('what the two signatures cover', () => {
    it('should sign the capsa id, version, total size, suite, creator id, creator key fingerprint and key commitment first', async () => {
      const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS)
        .addRecipient('recipient_1')
        .withSubject('signed')
        .withExpiration('2027-12-31T23:59:00Z');

      const built = await builder.build([makePartyKey('creator_1', CREATOR), makePartyKey('recipient_1', RECIPIENT)]);
      const capsa = built.capsa;
      const parts = [
        capsa.packageId,
        '3.0.0',
        '0',
        'CAPSARA-PQ1',
        'creator_1',
        creatorKeys.publicKeyFingerprint,
        `mk:${capsa.keyCommitment}`,
        `subject:${textDigest('subject', capsa.subjectIV, capsa.encryptedSubject, capsa.subjectAuthTag)}`,
        ...capsa.keychain.keys.map((entry) => `key:${entryDigest(capsa.packageId, 'creator_1', entry)}`),
      ];

      expect(signedOver(built, parts.join('|'))).toBe(true);

      // Each of the leading parts is bound: a string that differs in one of them is not what was signed
      const replacements: Array<[number, string]> = [
        [0, `capsa_${'A'.repeat(22)}`],
        [1, '2.0.1'],
        [2, '1'],
        [3, 'CAPSARA-PQ2'],
        [4, 'recipient_1'],
        [5, recipientKeys.publicKeyFingerprint],
        [6, `mk:${'0'.repeat(64)}`],
      ];
      for (const [index, value] of replacements) {
        const changed = [...parts];
        changed[index] = value;
        expect(signedOver(built, changed.join('|')), `part ${index}`).toBe(false);
      }
    });

    it('should sign the files, then structured, subject and body with their labels, then every keychain entry', async () => {
      const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS)
        .addRecipient('recipient_1')
        .withSubject('s')
        .withBody('b')
        .withStructured('k', 'v')
        .withExpiration('2027-12-31T23:59:00Z')
        .addFileFromBuffer(Buffer.from('first'), 'a.txt')
        .addFileFromBuffer(Buffer.from('second!'), 'b.txt');

      const built = await builder.build([
        makePartyKey('creator_1', CREATOR),
        makePartyKey('recipient_1', RECIPIENT),
        makePartyKey('delegate_1', DELEGATE, ['recipient_1']),
      ]);
      const capsa = built.capsa;
      const totalSize = capsa.files.reduce((sum, file) => sum + file.size, 0);
      const head = [
        capsa.packageId,
        '3.0.0',
        String(totalSize),
        'CAPSARA-PQ1',
        'creator_1',
        creatorKeys.publicKeyFingerprint,
        `mk:${capsa.keyCommitment}`,
      ];
      const fileParts = capsa.files.map((file) => `file:${fileDigest(file)}`);
      const structured = `structured:${textDigest('structured', capsa.structuredIV, capsa.encryptedStructured, capsa.structuredAuthTag)}`;
      const subject = `subject:${textDigest('subject', capsa.subjectIV, capsa.encryptedSubject, capsa.subjectAuthTag)}`;
      const body = `body:${textDigest('body', capsa.bodyIV, capsa.encryptedBody, capsa.bodyAuthTag)}`;
      const keyParts = capsa.keychain.keys.map((entry) => `key:${entryDigest(capsa.packageId, 'creator_1', entry)}`);

      expect(totalSize).toBe(12);
      expect(keyParts).toHaveLength(3);
      expect(signedOver(built, [...head, ...fileParts, structured, subject, body, ...keyParts].join('|'))).toBe(true);

      // Order and labels are part of what is signed
      expect(signedOver(built, [...head, ...fileParts, subject, structured, body, ...keyParts].join('|'))).toBe(false);
      expect(signedOver(built, [...head, ...[...fileParts].reverse(), structured, subject, body, ...keyParts].join('|'))).toBe(false);
      expect(signedOver(built, [...head, ...fileParts, structured, subject, body, ...[...keyParts].reverse()].join('|'))).toBe(false);
      expect(signedOver(built, [...head, ...fileParts, structured, subject, body, ...keyParts.slice(0, 2)].join('|'))).toBe(false);
      // A subject digest under the body label is another string
      const swappedLabels = [
        `subject:${textDigest('body', capsa.subjectIV, capsa.encryptedSubject, capsa.subjectAuthTag)}`,
        `body:${textDigest('subject', capsa.bodyIV, capsa.encryptedBody, capsa.bodyAuthTag)}`,
      ];
      expect(signedOver(built, [...head, ...fileParts, structured, ...swappedLabels, ...keyParts].join('|'))).toBe(false);
    });

    it('should sign related packages in the order given', async () => {
      const related = [`capsa_${'b'.repeat(22)}`, `capsa_${'a'.repeat(22)}`];
      const test = await buildTestCapsa({ relatedPackages: related });
      const id = test.built.capsa.packageId;

      const opened = decryptCapsa(test.response(), recipientKeys.privateKeyBundle, { requestedId: id, partyId: test.recipientId });
      expect(opened.metadata?.relatedPackages).toEqual(related);

      const reordered = test.response();
      reordered.metadata = { ...reordered.metadata, relatedPackages: [...related].reverse() };
      expect(() => decryptCapsa(reordered, recipientKeys.privateKeyBundle, { requestedId: id, partyId: test.recipientId }))
        .toThrow(expect.objectContaining({ code: 'SIGNATURE_VERIFICATION_FAILED' }));
    });
  });

  describe('a built capsa opens with the receiver', () => {
    it('is opened by the recipient, the creator and a delegate, each with its own key bundle', async () => {
      const test = await buildTestCapsa({
        creatorId: 'creator_1',
        recipientId: 'recipient_1',
        delegates: [{ id: 'delegate_1', keyIndex: DELEGATE }],
        structured: { claimId: 'CLM-123' },
        files: [{ filename: 'doc.txt', content: Buffer.from('file content') }],
      });
      const id = test.built.capsa.packageId;
      const callers: Array<[string, string]> = [
        ['recipient_1', recipientKeys.privateKeyBundle],
        ['creator_1', creatorKeys.privateKeyBundle],
        ['delegate_1', delegateKeys.privateKeyBundle],
      ];

      const masterKeys: Buffer[] = [];
      for (const [partyId, privateKeyBundle] of callers) {
        const opened = decryptCapsa(test.response(partyId), privateKeyBundle, { requestedId: id, partyId });

        expect(opened.subject, partyId).toBe('Test subject');
        expect(opened.body, partyId).toBe('Test body');
        expect(opened.structured, partyId).toEqual({ claimId: 'CLM-123' });
        expect(opened.creatorKeyFingerprint, partyId).toBe(creatorKeys.publicKeyFingerprint);
        expect(opened.files, partyId).toHaveLength(1);
        masterKeys.push(Buffer.from(opened._masterKey));
      }
      expect(masterKeys[0]!.equals(masterKeys[1]!)).toBe(true);
      expect(masterKeys[0]!.equals(masterKeys[2]!)).toBe(true);
    });

    it('is not opened with a key bundle the capsa was not built for', async () => {
      const test = await buildTestCapsa({ creatorId: 'creator_1', recipientId: 'recipient_1' });
      const id = test.built.capsa.packageId;

      expect(() => decryptCapsa(test.response('recipient_1'), delegateKeys.privateKeyBundle, { requestedId: id, partyId: 'recipient_1' }))
        .toThrow(expect.objectContaining({ code: 'PRIVATE_KEY_NOT_AVAILABLE' }));
    });

    it('verifies as built, before the server adds anything but the id and the creator', async () => {
      const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS)
        .addRecipient('recipient_1')
        .withSubject('round trip')
        .withExpiration('2027-12-31T23:59:00Z');
      const built = await builder.build([makePartyKey('creator_1', CREATOR), makePartyKey('recipient_1', RECIPIENT)]);

      const response = toResponse(built, 'creator_1', creatorKeys.publicKeyBundle, 'recipient_1');
      const opened = decryptCapsa(response, recipientKeys.privateKeyBundle, { requestedId: built.capsa.packageId });

      expect(opened.subject).toBe('round trip');
      expect(opened.version).toBe('3.0.0');
      expect(opened.suite).toBe('CAPSARA-PQ1');
    });
  });

  describe('recipient keys and client-side request limits', () => {
    function newBuilder(): CapsaBuilder {
      const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS);
      builder.addRecipient('recipient_1');
      builder.expiresAt = '2027-12-31T23:59:00Z';
      return builder;
    }

    const bothKeys = (): PartyKey[] => [makePartyKey('creator_1', CREATOR), makePartyKey('recipient_1', RECIPIENT)];

    it('fails with RECIPIENT_KEY_NOT_FOUND when the recipient has no party key', async () => {
      const builder = newBuilder().withSubject('hi');

      await expect(builder.build([makePartyKey('creator_1', CREATOR)])).rejects.toMatchObject({
        name: 'CapsaraError',
        code: 'RECIPIENT_KEY_NOT_FOUND',
        details: { partyId: 'recipient_1' },
        message: 'Recipient recipient_1 has no registered public key bundle',
      });
    });

    it('fails with RECIPIENT_KEY_NOT_FOUND when the recipient record has no public key bundle', async () => {
      const builder = newBuilder().withSubject('hi');
      const keys = [
        makePartyKey('creator_1', CREATOR),
        { ...makePartyKey('recipient_1', RECIPIENT), publicKeyBundle: null as unknown as PublicKeyBundle },
      ];

      await expect(builder.build(keys)).rejects.toMatchObject({ code: 'RECIPIENT_KEY_NOT_FOUND' });
    });

    it('accepts a self-send when the creator is the recipient and has a key', async () => {
      const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS)
        .addRecipient('creator_1')
        .withSubject('note to self')
        .withExpiration('2027-12-31T23:59:00Z');

      const built = await builder.build([makePartyKey('creator_1', CREATOR)]);

      expect(built.capsa.keychain.keys.map(k => k.party)).toContain('creator_1');
    });

    it.each([
      ['an empty list of records', (): PartyKey[] => []],
      ['a list of records without the creator', (): PartyKey[] => [makePartyKey('recipient_1', RECIPIENT)]],
    ])('accepts a self-send with no record for the creator, from %s, and builds the creator entry first', async (_label, records) => {
      const builder = new CapsaBuilder('creator_1', creatorKeys.privateKeyBundle, DEFAULT_LIMITS)
        .addRecipient('creator_1')
        .withSubject('note to self')
        .withExpiration('2027-12-31T23:59:00Z');

      const built = await builder.build(records());

      expect(built.capsa.keychain.keys).toHaveLength(1);
      const entry = built.capsa.keychain.keys[0]!;
      expect(entry.party).toBe('creator_1');
      expect(entry.permissions).toEqual([]);
      expect(entry.encryptedKey).toHaveLength(64);
      expect(entry.kemCiphertext).toHaveLength(2220);
      expect(entry.fingerprint).toBe(creatorKeys.publicKeyFingerprint);
    });

    it('builds the creator entry first when the creator has no record but the recipient does', async () => {
      const built = await newBuilder().withSubject('hi').build([makePartyKey('recipient_1', RECIPIENT)]);

      const keys = built.capsa.keychain.keys;
      expect(keys.map(k => k.party)).toEqual(['creator_1', 'recipient_1']);
      expect(keys[0]!.permissions).toEqual([]);
      expect(keys[0]!.fingerprint).toBe(creatorKeys.publicKeyFingerprint);
      expect(built.recipientKeyFingerprints.map(r => r.party)).toEqual(['creator_1', 'recipient_1']);
    });

    it('rejects an empty file buffer', async () => {
      const builder = newBuilder().addFileFromBuffer(Buffer.alloc(0), 'empty.txt');

      await expect(builder.build(bothKeys())).rejects.toThrow('File "empty.txt" is empty');
      await expect(builder.build(bothKeys())).rejects.toMatchObject({ code: 'BUILD_FAILED', details: { reason: 'EMPTY_FILE' } });
    });

    it('rejects an empty file on disk', async () => {
      const fs = await import('fs');
      const os = await import('os');
      const path = await import('path');
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'capsa-empty-'));
      const file = path.join(dir, 'zero.bin');
      fs.writeFileSync(file, Buffer.alloc(0));
      try {
        const builder = newBuilder().addFileFromPath(file);
        await expect(builder.build(bothKeys())).rejects.toThrow('File "zero.bin" is empty');
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    });

    it('accepts a one-byte file', async () => {
      const builder = newBuilder().addFileFromBuffer(Buffer.from('x'), 'one.txt');

      await expect(builder.build(bothKeys())).resolves.toBeDefined();
    });

    it('rejects a capsa whose JSON part exceeds 1 MiB even when each field is within its own limit', async () => {
      const builder = newBuilder()
        .withBody('b'.repeat(600_000))
        .withStructured({ blob: 's'.repeat(600_000) });

      await expect(builder.build(bothKeys())).rejects.toThrow(/exceeds the server limit of 1048576 bytes per JSON field/);
    });

    it('accepts a capsa whose JSON part is under 1 MiB', async () => {
      const builder = newBuilder().withBody('b'.repeat(500_000));

      const built = await builder.build(bothKeys());

      expect(Buffer.byteLength(JSON.stringify(built.capsa))).toBeLessThanOrEqual(SERVER_LIMITS.MAX_JSON_FIELD);
    });
  });
});
