/**
 * Tests for capsa-builder.ts - Fluent capsa builder (CAPSARA-PQ1)
 * @file tests/unit/builder/capsa-builder.test.ts
 */

import { describe, it, expect, vi, beforeEach, afterEach, type Mock } from 'vitest';
import * as crypto from 'crypto';
import * as fs from 'fs';
import type { FileInput, PartyKey, PublicKeyBundle, SystemLimits } from '../../../src/types/index.js';
import type { ParityVectors } from '../../fixtures/parity-vectors.js';

// Use vi.hoisted for mock functions
const { mockLookupMimeType } = vi.hoisted(() => ({
  mockLookupMimeType: vi.fn(),
}));

// Mock fs
vi.mock('fs', () => ({
  statSync: vi.fn(),
  readFileSync: vi.fn(),
}));

// Mock mimetype lookup
vi.mock('../../../src/internal/utils/mimetype-lookup.js', () => ({
  lookupMimeType: mockLookupMimeType,
}));

import { CapsaBuilder } from '../../../src/builder/capsa-builder.js';
import { SUITE_MESSAGES, VALIDATION_MESSAGES, creatorSigningKeysOf, validatePublicBundle } from '../../../src/internal/crypto/suite.js';
import { decryptCapsa, verifyCreatorSignature } from '../../../src/internal/decryptor/capsa-decryptor.js';
import { buildTestCapsa, toResponse, builderWithInternals } from '../../fixtures/capsas.js';
import { OTHER_FINGERPRINT, testKeyBundle, testPartyKey } from '../../fixtures/key-bundles.js';

const BASE64URL = /^[A-Za-z0-9_-]+$/;
const HEX64 = /^[a-f0-9]{64}$/;
const RELATED_CAPSA_ID = `capsa_${'A'.repeat(22)}`;

describe('CapsaBuilder', () => {
  const defaultLimits: SystemLimits = {
    maxFileSize: 50 * 1024 * 1024, // 50MB
    maxFilesPerCapsa: 100,
    maxTotalSize: 500 * 1024 * 1024, // 500MB
  };

  const creatorId = 'party_creator';
  const creatorBundle = testKeyBundle(0);
  const recipientBundle = testKeyBundle(1);
  const creatorPrivateKey = creatorBundle.privateKeyBundle;

  beforeEach(() => {
    vi.clearAllMocks();
    mockLookupMimeType.mockReturnValue('application/octet-stream');
    // Expirations in this file are fixed calendar dates, so the clock is pinned to keep them in the future.
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(new Date('2026-11-09T12:00:30.000Z'));
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  describe('constructor', () => {
    it('should create builder with creator info and limits', () => {
      const builder = new CapsaBuilder(creatorId, creatorPrivateKey, defaultLimits);
      expect(builder).toBeInstanceOf(CapsaBuilder);
    });
  });

  describe('addRecipient', () => {
    it('should add recipient and return this for chaining', () => {
      const builder = new CapsaBuilder(creatorId, creatorPrivateKey, defaultLimits);
      const result = builder.addRecipient('party_recipient');
      expect(result).toBe(builder);
    });

    it('should add a second recipient', () => {
      const builder = new CapsaBuilder(creatorId, creatorPrivateKey, defaultLimits);
      builder.addRecipient('party_1').addRecipient('party_2');

      expect(builder.getRecipientIds()).toEqual(['party_1', 'party_2']);
    });

    it('should count the same recipient added twice once', () => {
      const builder = new CapsaBuilder(creatorId, creatorPrivateKey, defaultLimits);
      builder.addRecipient('party_1').addRecipient('party_1');

      expect(builder.getRecipientIds()).toEqual(['party_1']);
    });
  });

  describe('addRecipients', () => {
    it('should add several recipients in order and return this', () => {
      const builder = new CapsaBuilder(creatorId, creatorPrivateKey, defaultLimits);
      const result = builder.addRecipients('party_1', 'party_2', 'party_1', 'party_3');

      expect(result).toBe(builder);
      expect(builder.getRecipientIds()).toEqual(['party_1', 'party_2', 'party_3']);
    });

    it('should add nothing when one party ID is invalid', () => {
      const builder = new CapsaBuilder(creatorId, creatorPrivateKey, defaultLimits);

      expect(() => builder.addRecipients('party_1', '')).toThrow(expect.objectContaining({ code: 'VALIDATION_ERROR' }));
      expect(builder.getRecipientIds()).toEqual([]);
    });
  });

  describe('getRecipientIds', () => {
    it('should return empty array when no recipients', () => {
      const builder = new CapsaBuilder(creatorId, creatorPrivateKey, defaultLimits);
      expect(builder.getRecipientIds()).toEqual([]);
    });

    it('should return the recipient ID', () => {
      const builder = new CapsaBuilder(creatorId, creatorPrivateKey, defaultLimits);
      builder.addRecipient('party_1');
      expect(builder.getRecipientIds()).toEqual(['party_1']);
    });
  });

  describe('addFile', () => {
    it('should add file from buffer', () => {
      const builder = new CapsaBuilder(creatorId, creatorPrivateKey, defaultLimits);
      const result = builder.addFile({
        filename: 'test.txt',
        buffer: Buffer.from('test content'),
      });
      expect(result).toBe(builder);
      expect(builder.getFileCount()).toBe(1);
    });

    it('should add file from path', () => {
      (fs.statSync as Mock).mockReturnValue({ size: 1024 });

      const builder = new CapsaBuilder(creatorId, creatorPrivateKey, defaultLimits);
      const result = builder.addFile({
        filename: 'document.pdf',
        path: '/path/to/document.pdf',
      });
      expect(result).toBe(builder);
      expect(builder.getFileCount()).toBe(1);
    });

    it('should throw if file exceeds size limit', () => {
      // The limit comes from the limits argument, so a 1 MiB limit and a buffer one byte over it is enough
      const smallLimits: SystemLimits = { ...defaultLimits, maxFileSize: 1024 * 1024 };
      const builder = new CapsaBuilder(creatorId, creatorPrivateKey, smallLimits);
      const largeBuffer = Buffer.alloc(1024 * 1024 + 1);

      expect(() =>
        builder.addFile({
          filename: 'large.bin',
          buffer: largeBuffer,
        })
      ).toThrow('File "large.bin" exceeds maximum size of 1MB (1048577 bytes)');
    });

    it('should throw if file count exceeds limit', () => {
      const limitedLimits: SystemLimits = { ...defaultLimits, maxFilesPerCapsa: 2 };
      const builder = new CapsaBuilder(creatorId, creatorPrivateKey, limitedLimits);

      builder.addFile({ filename: 'file1.txt', buffer: Buffer.from('1') });
      builder.addFile({ filename: 'file2.txt', buffer: Buffer.from('2') });

      expect(() =>
        builder.addFile({ filename: 'file3.txt', buffer: Buffer.from('3') })
      ).toThrow(/already has 2 files/);
    });

    it('should throw if file has neither path nor buffer', () => {
      const builder = new CapsaBuilder(creatorId, creatorPrivateKey, defaultLimits);
      expect(() =>
        builder.addFile({ filename: 'invalid.txt' } as any)
      ).toThrow(/must have either path or buffer/);
    });
  });

  describe('caller errors are VALIDATION_ERROR', () => {
    const validation = expect.objectContaining({ name: 'CapsaraError', code: 'VALIDATION_ERROR', statusCode: 0 });

    function builder(limits: SystemLimits = defaultLimits): CapsaBuilder {
      return new CapsaBuilder(creatorId, creatorPrivateKey, limits);
    }

    it('rejects an empty recipient id', () => {
      expect(() => builder().addRecipient('')).toThrow(validation);
    });

    it('rejects a recipient id over 100 characters but accepts exactly 100', () => {
      expect(() => builder().addRecipient('p'.repeat(101))).toThrow(validation);
      expect(() => builder().addRecipient('p'.repeat(100))).not.toThrow();
    });

    it('rejects a file over the size limit', () => {
      expect(() => builder().addFile({ filename: 'big.bin', buffer: Buffer.alloc(defaultLimits.maxFileSize + 1) })).toThrow(validation);
    });

    it('rejects a file beyond the file count limit', () => {
      const b = builder({ ...defaultLimits, maxFilesPerCapsa: 1 }).addFile({ filename: 'a', buffer: Buffer.from('a') });
      expect(() => b.addFile({ filename: 'b', buffer: Buffer.from('b') })).toThrow(validation);
    });

    it('rejects a file with neither path nor buffer', () => {
      expect(() => builder().addFile({ filename: 'x' } as FileInput)).toThrow(validation);
    });

    it('rejects an empty file name', () => {
      expect(() => builder().addFile({ filename: '', buffer: Buffer.from('a') })).toThrow(validation);
    });

    it('rejects a creator id over 100 characters (the server refuses it as a party id)', () => {
      expect(() => new CapsaBuilder('p'.repeat(101), creatorPrivateKey, defaultLimits)).toThrow(
        expect.objectContaining({ code: 'VALIDATION_ERROR', statusCode: 0, message: expect.stringContaining('Party ID (101 chars)') })
      );
      expect(() => new CapsaBuilder('p'.repeat(100), creatorPrivateKey, defaultLimits)).not.toThrow();
    });

    it('rejects a MIME type over 255 characters but accepts exactly 255', () => {
      expect(() => builder().addFile({ filename: 'a.txt', buffer: Buffer.from('a'), mimetype: 'text/' + 'x'.repeat(251) })).toThrow(
        expect.objectContaining({ code: 'VALIDATION_ERROR', statusCode: 0, message: expect.stringContaining('MIME type (256 chars)') })
      );
      expect(() => builder().addFile({ filename: 'a.txt', buffer: Buffer.from('a'), mimetype: 'text/' + 'x'.repeat(250) })).not.toThrow();
    });

    it.each([
      ['a bare word', 'not-a-reference'],
      ['a reference without an id', '@party_x'],
      ['a reference with a bad character', '@party x/id'],
      ['a non-http URL', 'ftp://example.com/x'],
    ])('rejects a transform that is %s', (_label, transform) => {
      expect(() => builder().addFile({ filename: 'a.txt', buffer: Buffer.from('a'), transform })).toThrow(
        expect.objectContaining({ code: 'VALIDATION_ERROR', statusCode: 0, message: expect.stringContaining('Transform must be') })
      );
    });

    it('accepts a transform that is an http(s) URL or a @partyId/id reference, and refuses one over 2048 characters', () => {
      expect(() => builder().addFile({ filename: 'a.txt', buffer: Buffer.from('a'), transform: 'https://example.com/transform?x=1' })).not.toThrow();
      expect(() => builder().addFile({ filename: 'b.txt', buffer: Buffer.from('b'), transform: '@party_abc-1/tr_9' })).not.toThrow();
      expect(() => builder().addFile({ filename: 'c.txt', buffer: Buffer.from('c'), transform: 'https://example.com/' + 'x'.repeat(2029) })).toThrow(
        expect.objectContaining({ code: 'VALIDATION_ERROR', statusCode: 0, message: expect.stringContaining('Transform (2049 chars)') })
      );
    });

    it('rejects a transform URL that contains a space (a transform is signed, so it is printable ASCII with no space)', () => {
      const b = builder();

      expect(() => b.addFile({ filename: 'a.txt', buffer: Buffer.from('a'), transform: 'https://example.com/a transform' })).toThrow(
        expect.objectContaining({
          name: 'CapsaraError',
          code: 'VALIDATION_ERROR',
          statusCode: 0,
          message: expect.stringContaining('printable ASCII characters and no spaces'),
        })
      );
      expect(b.getFileCount()).toBe(0);
    });

    it('rejects a file path that cannot be read', () => {
      (fs.statSync as Mock).mockImplementationOnce(() => {
        throw new Error("ENOENT: no such file or directory, stat '/missing.pdf'");
      });

      expect(() => builder().addFile({ filename: 'missing.pdf', path: '/missing.pdf' })).toThrow(
        expect.objectContaining({ code: 'VALIDATION_ERROR', statusCode: 0, message: expect.stringContaining('ENOENT') })
      );
    });

    it('rejects an invalid expiration date', () => {
      expect(() => builder().withExpiration('not a date')).toThrow(validation);
      expect(() => builder().withExpiration(new Date(Number.NaN))).toThrow(validation);
    });

    it.each([
      // (a lone string is the `withStructured(key, value)` overload in TypeScript, so it is not a case here)
      ['an array', [1, 2]],
      ['a number', 5],
      ['null', null],
      ['a boolean', true],
    ])('refuses structured data that is %s with VALIDATION_ERROR and keeps the existing fields', (_label, data) => {
      const b = builder().withStructured('kept', 1);

      expect(() => b.withStructured(data as unknown as Record<string, unknown>)).toThrow(
        expect.objectContaining({
          name: 'CapsaraError',
          code: 'VALIDATION_ERROR',
          statusCode: 0,
          message: 'Structured data must be a JSON object (not an array, string, number or null).',
        })
      );
      expect(b.structured).toEqual({ kept: 1 });
    });

    it('accepts only RFC 3339 date-times with seconds and an explicit UTC offset (shared vectors)', async () => {
      // fs is mocked in this file, so the shared vectors are read with the real module
      const realFs = await vi.importActual<typeof import('fs')>('fs');
      const { dates } = JSON.parse(
        realFs.readFileSync(new URL('../../fixtures/parity-vectors.json', import.meta.url), 'utf-8'),
      ) as ParityVectors;

      for (const { text, ms } of dates.accepted) {
        const floored = new Date(ms);
        floored.setUTCSeconds(0, 0);
        expect(builder().withExpiration(text).expiresAt?.toISOString(), text).toBe(floored.toISOString());
      }
      for (const text of dates.rejected) {
        expect(() => builder().withExpiration(text), JSON.stringify(text)).toThrow(
          expect.objectContaining({
            name: 'CapsaraError',
            code: 'VALIDATION_ERROR',
            statusCode: 0,
            message: `Invalid expiration date: ${text}. ${dates.rule}`,
          })
        );
      }
    });

    it('does not change the caller\'s Date when rounding the expiration', () => {
      const date = new Date('2030-01-01T10:20:30.400Z');
      const b = builder().withExpiration(date);
      expect(date.toISOString()).toBe('2030-01-01T10:20:30.400Z');
      expect(b.expiresAt?.toISOString()).toBe('2030-01-01T10:20:00.000Z');
    });
  });

  describe('getFileCount', () => {
    it('should return 0 when no files', () => {
      const builder = new CapsaBuilder(creatorId, creatorPrivateKey, defaultLimits);
      expect(builder.getFileCount()).toBe(0);
    });

    it('should return correct count after adding files', () => {
      const builder = new CapsaBuilder(creatorId, creatorPrivateKey, defaultLimits);
      builder.addFile({ filename: 'file1.txt', buffer: Buffer.from('1') });
      builder.addFile({ filename: 'file2.txt', buffer: Buffer.from('2') });
      expect(builder.getFileCount()).toBe(2);
    });
  });

  describe('expiresAt property', () => {
    it('should set and get expiration date', () => {
      const builder = new CapsaBuilder(creatorId, creatorPrivateKey, defaultLimits);
      const expDate = new Date('2025-12-31T23:59:30.500Z');
      builder.expiresAt = expDate;

      // Should be normalized (seconds/ms set to 0)
      const result = builder.expiresAt;
      expect(result?.getSeconds()).toBe(0);
      expect(result?.getMilliseconds()).toBe(0);
    });

    it('should accept string date', () => {
      const builder = new CapsaBuilder(creatorId, creatorPrivateKey, defaultLimits);
      builder.expiresAt = '2025-06-15T10:30:45Z';

      const result = builder.expiresAt;
      expect(result).toBeInstanceOf(Date);
      expect(result?.getSeconds()).toBe(0);
    });

    it('should return undefined when not set', () => {
      const builder = new CapsaBuilder(creatorId, creatorPrivateKey, defaultLimits);
      expect(builder.expiresAt).toBeUndefined();
    });

    it('should allow clearing expiration', () => {
      const builder = new CapsaBuilder(creatorId, creatorPrivateKey, defaultLimits);
      builder.expiresAt = new Date();
      builder.expiresAt = undefined;
      expect(builder.expiresAt).toBeUndefined();
    });
  });

  describe('subject and body properties', () => {
    it('should allow setting subject', () => {
      const builder = new CapsaBuilder(creatorId, creatorPrivateKey, defaultLimits);
      builder.subject = 'Test Subject';
      expect(builder.subject).toBe('Test Subject');
    });

    it('should allow setting body', () => {
      const builder = new CapsaBuilder(creatorId, creatorPrivateKey, defaultLimits);
      builder.body = 'This is the body content';
      expect(builder.body).toBe('This is the body content');
    });
  });

  describe('structured property', () => {
    it('should allow setting structured data', () => {
      const builder = new CapsaBuilder(creatorId, creatorPrivateKey, defaultLimits);
      builder.structured = { key: 'value', nested: { data: 123 } };
      expect(builder.structured).toEqual({ key: 'value', nested: { data: 123 } });
    });
  });

  describe('metadata property', () => {
    it('should allow setting metadata fields', () => {
      const builder = new CapsaBuilder(creatorId, creatorPrivateKey, defaultLimits);
      builder.metadata.label = 'Important Document';
      builder.metadata.tags = ['urgent', 'legal'];
      builder.metadata.notes = 'Please review';

      expect(builder.metadata.label).toBe('Important Document');
      expect(builder.metadata.tags).toEqual(['urgent', 'legal']);
    });
  });

  describe('build', () => {
    /**
     * Builder with an expiration already set.
     * build() requires one — retention is a per-record decision with no safe default —
     * so every build test needs it, and these tests are not about that rule.
     */
    const makeBuildableBuilder = () => {
      const builder = new CapsaBuilder(creatorId, creatorPrivateKey, defaultLimits);
      builder.expiresAt = '2027-12-31T23:59:00Z';
      return builder;
    };

    const creatorKey: PartyKey = testPartyKey('party_creator', 0);
    const recipientKey: PartyKey = testPartyKey('party_recipient', 1);

    beforeEach(() => {
      (fs.readFileSync as Mock).mockReturnValue(Buffer.from('file content'));
      (fs.statSync as Mock).mockReturnValue({ size: 100 });
    });

    it('should build capsa with files', async () => {
      const builder = makeBuildableBuilder();
      builder.addRecipient('party_recipient');
      builder.addFile({ filename: 'test.txt', buffer: Buffer.from('test content') });

      const result = await builder.build([creatorKey, recipientKey]);

      expect(result.capsa.packageId).toMatch(/^capsa_[A-Za-z0-9_-]{22}$/);
      expect(result.capsa.version).toBe('3.0.0');
      expect(result.capsa.suite).toBe('CAPSARA-PQ1');
      expect(result.capsa.keyCommitment).toMatch(HEX64);
      expect(result.capsa.signatures.map((s) => s.algorithm)).toEqual(['ML-DSA-87', 'ECDSA-P384-SHA384']);
      expect(result.files).toHaveLength(1);
    });

    it('should not write the members of the earlier capsa format', async () => {
      const builder = makeBuildableBuilder();
      builder.addRecipient('party_recipient');
      builder.addFile({ filename: 'test.txt', buffer: Buffer.from('test content') });

      const result = await builder.build([creatorKey, recipientKey]);

      expect(result.capsa).not.toHaveProperty('signature');
      expect(result.capsa).not.toHaveProperty('deliveryPriority');
      expect(result.capsa.keychain).not.toHaveProperty('algorithm');
      expect(Object.keys(result.capsa.keychain)).toEqual(['keys']);
    });

    it('should write two signatures of the exact lengths of the suite', async () => {
      const builder = makeBuildableBuilder();
      builder.addRecipient('party_recipient');
      builder.addFile({ filename: 'test.txt', buffer: Buffer.from('test content') });

      const result = await builder.build([creatorKey, recipientKey]);

      expect(result.capsa.signatures).toHaveLength(2);
      const [mlDsa, ecdsa] = result.capsa.signatures;
      expect(Object.keys(mlDsa!)).toEqual(['algorithm', 'signature']);
      expect(Object.keys(ecdsa!)).toEqual(['algorithm', 'signature']);
      expect(mlDsa!.signature).toMatch(BASE64URL);
      expect(ecdsa!.signature).toMatch(BASE64URL);
      expect(Buffer.from(mlDsa!.signature, 'base64url')).toHaveLength(4627);
      expect(Buffer.from(ecdsa!.signature, 'base64url')).toHaveLength(96);
    });

    it('should write a wrapped key, a KEM ciphertext, an IV, a salt and the bundle fingerprint in each keychain entry', async () => {
      const builder = makeBuildableBuilder();
      builder.addRecipient('party_recipient');
      builder.addFile({ filename: 'test.txt', buffer: Buffer.from('test content') });

      const result = await builder.build([creatorKey, recipientKey]);
      const keys = result.capsa.keychain.keys;

      expect(keys.map((k) => k.party)).toEqual(['party_creator', 'party_recipient']);
      for (const entry of keys) {
        expect(entry.encryptedKey).toMatch(BASE64URL);
        expect(entry.encryptedKey).toHaveLength(64);
        expect(entry.kemCiphertext).toMatch(BASE64URL);
        expect(entry.kemCiphertext).toHaveLength(2220);
        expect(entry.iv).toHaveLength(16);
        expect(entry.salt).toMatch(BASE64URL);
        expect(entry.salt).toHaveLength(22);
      }
      expect(keys[0]!.fingerprint).toBe(creatorBundle.publicKeyFingerprint);
      expect(keys[1]!.fingerprint).toBe(recipientBundle.publicKeyFingerprint);
      expect(keys[0]!.permissions).toEqual([]);
      expect(keys[1]!.permissions).toEqual(['read']);
      // Every entry has its own salt, IV, encapsulation and wrapped key
      expect(keys[0]!.salt).not.toBe(keys[1]!.salt);
      expect(keys[0]!.iv).not.toBe(keys[1]!.iv);
      expect(keys[0]!.kemCiphertext).not.toBe(keys[1]!.kemCiphertext);
      expect(keys[0]!.encryptedKey).not.toBe(keys[1]!.encryptedKey);
    });

    it('should return recipientKeyFingerprints that mirror the keychain in order', async () => {
      const builder = makeBuildableBuilder();
      builder.addRecipient('party_recipient');
      builder.addFile({ filename: 'test.txt', buffer: Buffer.from('test content') });

      const result = await builder.build([creatorKey, recipientKey, testPartyKey('party_delegate', 2, ['party_recipient'])]);

      expect(result.recipientKeyFingerprints).toEqual([
        { party: 'party_creator', fingerprint: creatorBundle.publicKeyFingerprint },
        { party: 'party_recipient', fingerprint: recipientBundle.publicKeyFingerprint },
        { party: 'party_delegate', fingerprint: testKeyBundle(2).publicKeyFingerprint },
      ]);
      expect(result.recipientKeyFingerprints).toEqual(
        result.capsa.keychain.keys.map((entry) => ({ party: entry.party, fingerprint: entry.fingerprint }))
      );
    });

    it('should write the shared wire form for expiresAt and keychain entries', async () => {
      const realFs = await vi.importActual<typeof import('fs')>('fs');
      const vectors = JSON.parse(
        realFs.readFileSync(new URL('../../fixtures/parity-vectors.json', import.meta.url), 'utf-8'),
      ) as ParityVectors;
      const builder = new CapsaBuilder(creatorId, creatorPrivateKey, defaultLimits);
      builder.expiresAt = vectors.wire.expiration.instant;
      builder.addRecipient('party_recipient');
      builder.addFile({ filename: 'test.txt', buffer: Buffer.from('test content') });

      const result = await builder.build([creatorKey, recipientKey]);
      const upload = JSON.parse(JSON.stringify(result.capsa)) as {
        accessControl: { expiresAt: string };
        keychain: { keys: Array<Record<string, unknown>> };
      };

      expect(upload.accessControl.expiresAt).toBe(vectors.wire.expiration.uploadText);
      for (const entry of upload.keychain.keys) {
        expect(Object.keys(entry).every((key) => vectors.wire.keychainEntryKeys.includes(key))).toBe(true);
      }
    });

    it('should encrypt subject and body when set', async () => {
      const builder = makeBuildableBuilder();
      builder.addRecipient('party_recipient');
      builder.subject = 'Test Subject';
      builder.body = 'Test Body';
      builder.addFile({ filename: 'test.txt', buffer: Buffer.from('content') });

      const result = await builder.build([creatorKey, recipientKey]);

      expect(result.capsa.encryptedSubject).toMatch(BASE64URL);
      expect(result.capsa.subjectIV).toHaveLength(16);
      expect(result.capsa.subjectAuthTag).toHaveLength(22);
      expect(result.capsa.encryptedBody).toMatch(BASE64URL);
      expect(result.capsa.bodyIV).toHaveLength(16);
      expect(result.capsa.bodyAuthTag).toHaveLength(22);
      // AES-GCM ciphertext is as long as the plaintext
      expect(Buffer.from(result.capsa.encryptedSubject!, 'base64url')).toHaveLength('Test Subject'.length);
      expect(Buffer.from(result.capsa.encryptedBody!, 'base64url')).toHaveLength('Test Body'.length);
    });

    it('should encrypt structured data when set', async () => {
      const builder = makeBuildableBuilder();
      builder.addRecipient('party_recipient');
      builder.structured = { custom: 'data' };
      builder.addFile({ filename: 'test.txt', buffer: Buffer.from('content') });

      const result = await builder.build([creatorKey, recipientKey]);

      expect(result.capsa.encryptedStructured).toMatch(BASE64URL);
      expect(result.capsa.structuredIV).toHaveLength(16);
      expect(result.capsa.structuredAuthTag).toHaveLength(22);
    });

    it('should omit an empty subject: none of its three members exists', async () => {
      const builder = makeBuildableBuilder();
      builder.addRecipient('party_recipient');
      builder.withSubject('').withBody('Body only');

      const result = await builder.build([creatorKey, recipientKey]);

      expect(result.capsa).not.toHaveProperty('encryptedSubject');
      expect(result.capsa).not.toHaveProperty('subjectIV');
      expect(result.capsa).not.toHaveProperty('subjectAuthTag');
      expect(result.capsa.encryptedBody).toMatch(BASE64URL);
    });

    it('should include metadata when set', async () => {
      const builder = makeBuildableBuilder();
      builder.addRecipient('party_recipient');
      builder.metadata.label = 'Test Label';
      builder.metadata.tags = ['tag1'];
      builder.addFile({ filename: 'test.txt', buffer: Buffer.from('content') });

      const result = await builder.build([creatorKey, recipientKey]);

      expect(result.capsa.metadata?.label).toBe('Test Label');
      expect(result.capsa.metadata?.tags).toEqual(['tag1']);
    });

    it('should handle file from path', async () => {
      (fs.statSync as Mock).mockReturnValue({ size: 500 });
      (fs.readFileSync as Mock).mockReturnValue(Buffer.from('file from disk'));

      const builder = makeBuildableBuilder();
      builder.addRecipient('party_recipient');
      builder.addFile({ filename: 'doc.pdf', path: '/path/to/doc.pdf' });

      const result = await builder.build([creatorKey, recipientKey]);

      expect(fs.readFileSync).toHaveBeenCalledWith('/path/to/doc.pdf');
      expect(result.files).toHaveLength(1);
      expect(result.files[0]!.data).toHaveLength('file from disk'.length);
    });

    it('should send the gzip when it is smaller than the file', async () => {
      const builder = makeBuildableBuilder();
      builder.addRecipient('party_recipient');
      builder.addFile({ filename: 'test.txt', buffer: Buffer.from('a'.repeat(2000)) });

      const result = await builder.build([creatorKey, recipientKey]);

      const file = result.files[0]!;
      expect(file.metadata).toMatchObject({ compressed: true, compressionAlgorithm: 'gzip', originalSize: 2000 });
      expect(file.data.length).toBeLessThan(2000);
      expect(file.metadata.size).toBe(file.data.length);
    });

    it('should send a random 1 KiB file plain with no compression metadata', async () => {
      // fs is mocked in this file, so the shared vectors are read with the real module
      const realFs = await vi.importActual<typeof import('fs')>('fs');
      const vectors = JSON.parse(
        realFs.readFileSync(new URL('../../fixtures/parity-vectors.json', import.meta.url), 'utf-8'),
      ) as ParityVectors;
      const randomFile = Buffer.from(vectors.gzip.cases.find((c) => c.name === 'random 1 KiB')!.data!, 'base64');

      const builder = makeBuildableBuilder();
      builder.addRecipient('party_recipient');
      builder.addFile({ filename: 'random.bin', buffer: randomFile });

      const result = await builder.build([creatorKey, recipientKey]);

      const metadata = result.files[0]!.metadata;
      expect(metadata.size).toBe(randomFile.length);
      expect(metadata.compressed).toBeUndefined();
      expect(metadata.compressionAlgorithm).toBeUndefined();
      expect(metadata.originalSize).toBeUndefined();
    });

    it('should not compress when disabled on file', async () => {
      const builder = makeBuildableBuilder();
      builder.addRecipient('party_recipient');
      builder.addFile({
        filename: 'test.txt',
        buffer: Buffer.from('a'.repeat(2000)),
        compress: false,
      });

      const result = await builder.build([creatorKey, recipientKey]);

      const metadata = result.files[0]!.metadata;
      expect(metadata.size).toBe(2000);
      expect(metadata.compressed).toBeUndefined();
      expect(metadata.compressionAlgorithm).toBeUndefined();
      expect(metadata.originalSize).toBeUndefined();
    });

    it('should set the file hash to the SHA-256 of the encrypted blob', async () => {
      const builder = makeBuildableBuilder();
      builder.addRecipient('party_recipient');
      builder.addFile({ filename: 'test.txt', buffer: Buffer.from('content to hash') });

      const result = await builder.build([creatorKey, recipientKey]);

      const file = result.files[0]!;
      expect(file.metadata.hash).toBe(crypto.createHash('sha256').update(file.data).digest('hex'));
      expect(file.metadata.hashAlgorithm).toBe('SHA-256');
      expect(file.metadata.iv).toHaveLength(16);
      expect(file.metadata.authTag).toHaveLength(22);
      expect(file.metadata.filenameIV).toHaveLength(16);
      expect(file.metadata.filenameAuthTag).toHaveLength(22);
    });

    it('should use provided mimetype over lookup', async () => {
      mockLookupMimeType.mockReturnValue('text/plain');

      const builder = makeBuildableBuilder();
      builder.addRecipient('party_recipient');
      builder.addFile({
        filename: 'test.txt',
        buffer: Buffer.from('content'),
        mimetype: 'application/custom',
      });

      const result = await builder.build([creatorKey, recipientKey]);

      expect(result.files[0]?.metadata.mimetype).toBe('application/custom');
    });

    it('should look up mimetype from path when not provided', async () => {
      mockLookupMimeType.mockReturnValue('application/pdf');
      (fs.statSync as Mock).mockReturnValue({ size: 100 });
      (fs.readFileSync as Mock).mockReturnValue(Buffer.from('pdf content'));

      const builder = makeBuildableBuilder();
      builder.addRecipient('party_recipient');
      builder.addFile({
        filename: 'document.pdf',
        path: '/path/to/document.pdf',
      });

      const result = await builder.build([creatorKey, recipientKey]);

      expect(mockLookupMimeType).toHaveBeenCalledWith('document.pdf');
      expect(result.files[0]?.metadata.mimetype).toBe('application/pdf');
    });

    it.each([
      ['Text/Plain; charset=UTF-8', 'text/plain'],
      ['  APPLICATION/JSON\t', 'application/json'],
      ['image/svg+xml;q=1', 'image/svg+xml'],
    ])('should normalize the media type %j to %s', async (stated, expected) => {
      const builder = makeBuildableBuilder();
      builder.addRecipient('party_recipient');
      builder.addFile({ filename: 'test.txt', buffer: Buffer.from('content'), mimetype: stated });

      const result = await builder.build([creatorKey, recipientKey]);

      expect(result.files[0]?.metadata.mimetype).toBe(expected);
      expect(result.capsa.files[0]?.mimetype).toBe(expected);
    });

    it('should include delegates in keychain', async () => {
      const delegateKey = testPartyKey('party_delegate', 2, ['party_recipient']); // Delegate for recipient

      const builder = makeBuildableBuilder();
      builder.addRecipient('party_recipient');
      builder.addFile({ filename: 'test.txt', buffer: Buffer.from('content') });

      const result = await builder.build([creatorKey, recipientKey, delegateKey]);

      // Should have creator, recipient, and delegate
      expect(result.capsa.keychain.keys.length).toBe(3);

      const delegateEntry = result.capsa.keychain.keys.find(k => k.party === 'party_delegate');
      expect(delegateEntry?.permissions).toEqual(['delegate']);
      expect(delegateEntry?.actingFor).toEqual(['party_recipient']);
      expect(delegateEntry?.encryptedKey).toHaveLength(64);
      expect(delegateEntry?.kemCiphertext).toHaveLength(2220);
      expect(delegateEntry?.fingerprint).toBe(testKeyBundle(2).publicKeyFingerprint);
    });

    it('should skip delegates not acting for this capsa recipients', async () => {
      const delegateKey = testPartyKey('party_delegate', 2, ['party_other']); // Delegate for someone NOT in this capsa

      const builder = makeBuildableBuilder();
      builder.addRecipient('party_recipient');
      builder.addFile({ filename: 'test.txt', buffer: Buffer.from('content') });

      const result = await builder.build([creatorKey, recipientKey, delegateKey]);

      // Should only have creator and recipient (delegate skipped)
      expect(result.capsa.keychain.keys.length).toBe(2);
      expect(result.capsa.keychain.keys.find(k => k.party === 'party_delegate')).toBeUndefined();
    });

    it('should set accessControl expiresAt', async () => {
      const builder = makeBuildableBuilder();
      builder.addRecipient('party_recipient');
      builder.expiresAt = '2027-12-31T23:59:00Z';
      builder.addFile({ filename: 'test.txt', buffer: Buffer.from('content') });

      const result = await builder.build([creatorKey, recipientKey]);

      expect(result.capsa.accessControl.expiresAt).toBe('2027-12-31T23:59:00.000Z');
    });

    it('should throw if total size exceeds limit', async () => {
      const smallLimits: SystemLimits = { ...defaultLimits, maxTotalSize: 100 };

      const builder = new CapsaBuilder(creatorId, creatorPrivateKey, smallLimits);
      builder.expiresAt = '2027-12-31T23:59:00Z';
      builder.addRecipient('party_recipient');
      // 200 encrypted bytes: over the 100-byte total
      builder.addFile({ filename: 'test.txt', buffer: Buffer.alloc(200, 0x61), compress: false });

      await expect(builder.build([creatorKey, recipientKey])).rejects.toThrow(/exceeds maximum/);
    });

    it('should require an expiration', async () => {
      // Retention depends on the record — months for a claim, years for driver
      // records — so there is no default that would be right often enough to have one
      const builder = new CapsaBuilder(creatorId, creatorPrivateKey, defaultLimits);
      builder.addRecipient('party_recipient');
      builder.addFile({ filename: 'test.txt', buffer: Buffer.from('content') });

      await expect(builder.build([creatorKey, recipientKey]))
        .rejects.toThrow(/Expiration is required/);
    });

    it('should name withExpiration in the error so the fix is obvious', async () => {
      const builder = new CapsaBuilder(creatorId, creatorPrivateKey, defaultLimits);
      builder.addRecipient('party_recipient');
      builder.addFile({ filename: 'test.txt', buffer: Buffer.from('content') });

      await expect(builder.build([creatorKey, recipientKey]))
        .rejects.toThrow(/withExpiration\(\)/);
    });

    describe('build refusals are BUILD_FAILED with a reason', () => {
      function buildFailed(reason: string) {
        return expect.objectContaining({ name: 'CapsaraError', code: 'BUILD_FAILED', statusCode: 0, details: { reason } });
      }

      it('reports a missing expiration as EXPIRATION_REQUIRED', async () => {
        const builder = new CapsaBuilder(creatorId, creatorPrivateKey, defaultLimits)
          .addRecipient('party_recipient')
          .addFile({ filename: 'a.txt', buffer: Buffer.from('a') });

        await expect(builder.build([creatorKey, recipientKey])).rejects.toEqual(buildFailed('EXPIRATION_REQUIRED'));
      });

      it('reports a missing recipient as NO_RECIPIENT', async () => {
        const builder = makeBuildableBuilder().addFile({ filename: 'a.txt', buffer: Buffer.from('a') });

        await expect(builder.build([creatorKey, recipientKey])).rejects.toEqual(buildFailed('NO_RECIPIENT'));
      });

      it('reports no files and no message as the code NO_CONTENT, not a build reason', async () => {
        const builder = makeBuildableBuilder().addRecipient('party_recipient');

        const error = await builder.build([creatorKey, recipientKey]).catch((e: unknown) => e);

        expect(error).toMatchObject({
          name: 'CapsaraError',
          code: 'NO_CONTENT',
          statusCode: 0,
          message: 'This capsa has no content: it needs a file, a subject, a body or structured data.',
        });
        expect((error as { details?: unknown }).details).toBeUndefined();
      });

      it('reports empty subject and body as NO_CONTENT: an empty text is omitted', async () => {
        const builder = makeBuildableBuilder().addRecipient('party_recipient').withSubject('').withBody('');

        await expect(builder.build([creatorKey, recipientKey])).rejects.toMatchObject({ code: 'NO_CONTENT', statusCode: 0 });
      });

      it('counts structured data as content', async () => {
        const builder = makeBuildableBuilder().addRecipient('party_recipient').withStructured({ claimNumber: 'CLM-1' });

        const built = await builder.build([creatorKey, recipientKey]);

        expect(built.capsa.encryptedStructured).toBeDefined();
        expect(built.capsa.encryptedSubject).toBeUndefined();
        expect(built.capsa.encryptedBody).toBeUndefined();
      });

      it('reports an empty file as EMPTY_FILE', async () => {
        const builder = makeBuildableBuilder().addRecipient('party_recipient').addFile({ filename: 'e.txt', buffer: Buffer.alloc(0) });

        await expect(builder.build([creatorKey, recipientKey])).rejects.toEqual(buildFailed('EMPTY_FILE'));
      });

      it('reports a media type that cannot be normalized as INVALID_MIMETYPE', async () => {
        for (const mimetype of ['not a media type', 'text', 'text/', '/plain', '; charset=utf-8']) {
          const builder = makeBuildableBuilder()
            .addRecipient('party_recipient')
            .addFile({ filename: 'a.txt', buffer: Buffer.from('a'), mimetype });

          await expect(builder.build([creatorKey, recipientKey]), mimetype).rejects.toEqual(buildFailed('INVALID_MIMETYPE'));
        }
      });

      it('reports an empty file before a media type that cannot be normalized', async () => {
        const builder = makeBuildableBuilder()
          .addRecipient('party_recipient')
          .addFile({ filename: 'e.txt', buffer: Buffer.alloc(0), mimetype: 'not a media type' });

        await expect(builder.build([creatorKey, recipientKey])).rejects.toEqual(buildFailed('EMPTY_FILE'));
      });

      it('reports a repeated IV as DUPLICATE_IV and returns no capsa', async () => {
        const builder = builderWithInternals(creatorId, creatorPrivateKey, defaultLimits, { allocateIv: () => Buffer.alloc(12, 7) })
          .withExpiration('2027-12-31T23:59:00Z')
          .addRecipient('party_recipient')
          .withSubject('subject')
          .addFile({ filename: 'a.txt', buffer: Buffer.from('a') });

        await expect(builder.build([creatorKey, recipientKey])).rejects.toEqual(buildFailed('DUPLICATE_IV'));
      });

      it('builds with an allocator that never repeats an IV', async () => {
        let counter = 0;
        const allocateIv = vi.fn(() => {
          const iv = Buffer.alloc(12);
          iv.writeUInt32BE(++counter, 8);
          return iv;
        });
        const builder = builderWithInternals(creatorId, creatorPrivateKey, defaultLimits, { allocateIv })
          .withExpiration('2027-12-31T23:59:00Z')
          .addRecipient('party_recipient')
          .withSubject('subject')
          .addFile({ filename: 'a.txt', buffer: Buffer.from('a') });

        const result = await builder.build([creatorKey, recipientKey]);

        // File content, file name, subject and two keychain entries
        expect(allocateIv).toHaveBeenCalledTimes(5);
        expect(result.capsa.files[0]!.iv).toBe(Buffer.from('000000000000000000000001', 'hex').toString('base64url'));
      });

      it('reports a file path that cannot be read at build time as FILE_READ_FAILED', async () => {
        (fs.statSync as Mock).mockReturnValue({ size: 10 });
        (fs.readFileSync as Mock).mockImplementationOnce(() => {
          throw new Error('EACCES: permission denied');
        });
        const builder = makeBuildableBuilder().addRecipient('party_recipient').addFile({ filename: 'x.pdf', path: '/x.pdf' });

        await expect(builder.build([creatorKey, recipientKey])).rejects.toEqual(buildFailed('FILE_READ_FAILED'));
      });

      it('reports the total size limit as TOTAL_SIZE_EXCEEDED', async () => {
        const builder = new CapsaBuilder(creatorId, creatorPrivateKey, { ...defaultLimits, maxTotalSize: 100 })
          .withExpiration('2027-12-31T23:59:00Z')
          .addRecipient('party_recipient')
          .addFile({ filename: 'a.txt', buffer: Buffer.alloc(200, 0x61), compress: false });

        await expect(builder.build([creatorKey, recipientKey])).rejects.toEqual(buildFailed('TOTAL_SIZE_EXCEEDED'));
      });

      it('reports metadata over the limits as VALIDATION_ERROR with a specific reason, never BUILD_FAILED', async () => {
        const cases: Array<[string, (b: CapsaBuilder) => void]> = [
          ['METADATA_LABEL_TOO_LONG', (b) => { b.metadata.label = 'l'.repeat(513); }],
          ['TOO_MANY_TAGS', (b) => { b.metadata.tags = Array.from({ length: 101 }, (_, i) => `t${i}`); }],
          ['TAG_TOO_LONG', (b) => { b.metadata.tags = ['t'.repeat(101)]; }],
          ['METADATA_NOTES_TOO_LONG', (b) => { b.metadata.notes = 'n'.repeat(10_241); }],
          ['TOO_MANY_RELATED_PACKAGES', (b) => { b.metadata.relatedPackages = Array.from({ length: 51 }, (_, i) => `p${i}`); }],
          ['RELATED_PACKAGE_TOO_LONG', (b) => { b.metadata.relatedPackages = [RELATED_CAPSA_ID, 'p'.repeat(101)]; }],
        ];

        for (const [reason, apply] of cases) {
          const builder = makeBuildableBuilder().addRecipient('party_recipient').addFile({ filename: 'a.txt', buffer: Buffer.from('a') });
          apply(builder);
          await expect(builder.build([creatorKey, recipientKey]), reason).rejects.toEqual(
            expect.objectContaining({ name: 'CapsaraError', code: 'VALIDATION_ERROR', statusCode: 0, details: { reason } })
          );
        }
      });

      it('counts metadata limits in UTF-16 code units', async () => {
        const over = makeBuildableBuilder().addRecipient('party_recipient').addFile({ filename: 'a.txt', buffer: Buffer.from('a') });
        // 257 characters of U+1F600 are 514 code units
        over.metadata.label = '\u{1F600}'.repeat(257);
        await expect(over.build([creatorKey, recipientKey])).rejects.toMatchObject({
          code: 'VALIDATION_ERROR',
          details: { reason: 'METADATA_LABEL_TOO_LONG' },
        });

        const atLimit = makeBuildableBuilder().addRecipient('party_recipient').addFile({ filename: 'a.txt', buffer: Buffer.from('a') });
        atLimit.metadata.label = '\u{1F600}'.repeat(256);
        atLimit.metadata.tags = Array.from({ length: 100 }, () => 't'.repeat(100));
        atLimit.metadata.notes = 'n'.repeat(10_240);
        await expect(atLimit.build([creatorKey, recipientKey])).resolves.toBeDefined();
      });

      it('reports a capsa JSON over 1 MiB as FIELD_TOO_LARGE with the reason CAPSA_JSON_TOO_LARGE', async () => {
        // Each text is under its own cap and the JSON together is over 1048576 bytes
        const builder = makeBuildableBuilder()
          .addRecipient('party_recipient')
          .withSubject('a'.repeat(49_152))
          .withBody('b'.repeat(700_000))
          .withStructured({ x: 'c'.repeat(99_992) });

        await expect(builder.build([creatorKey, recipientKey])).rejects.toEqual(
          expect.objectContaining({ name: 'CapsaraError', code: 'FIELD_TOO_LARGE', statusCode: 0, details: { reason: 'CAPSA_JSON_TOO_LARGE' } })
        );
      });

      describe('expiration window', () => {
        const NOW = Date.parse('2026-11-09T12:00:30.000Z');
        const DAY = 24 * 60 * 60 * 1000;

        beforeEach(() => {
          vi.useFakeTimers({ toFake: ['Date'] });
          vi.setSystemTime(NOW);
        });

        afterEach(() => {
          vi.useRealTimers();
        });

        function builderWith(limits: SystemLimits, capsaExpiry: string, fileExpiry?: string | Date): CapsaBuilder {
          return new CapsaBuilder(creatorId, creatorPrivateKey, limits)
            .withExpiration(capsaExpiry)
            .addRecipient('party_recipient')
            .addFile({ filename: 'a.txt', buffer: Buffer.from('a'), ...(fileExpiry !== undefined && { expiresAt: fileExpiry }) });
        }

        const iso = (ms: number) => new Date(ms).toISOString();

        it('rejects a capsa expiration in the past or at the current minute', async () => {
          await expect(builderWith(defaultLimits, '2026-11-08T12:00:00Z').build([creatorKey, recipientKey]))
            .rejects.toEqual(buildFailed('EXPIRATION_IN_PAST'));
          await expect(builderWith(defaultLimits, '2026-11-09T12:00:45Z').build([creatorKey, recipientKey]))
            .rejects.toEqual(buildFailed('EXPIRATION_IN_PAST'));
        });

        it('accepts a capsa expiring in the next minute', async () => {
          await expect(builderWith(defaultLimits, '2026-11-09T12:01:00Z').build([creatorKey, recipientKey])).resolves.toBeDefined();
        });

        it('rejects a capsa expiration more than 3650 days ahead when limits give none', async () => {
          const error = await builderWith(defaultLimits, iso(NOW + 3651 * DAY)).build([creatorKey, recipientKey]).catch((e: unknown) => e);

          expect(error).toEqual(buildFailed('EXPIRATION_TOO_FAR'));
          expect((error as Error).message).toContain('more than 3650 days in the future');
        });

        it('accepts a capsa expiration exactly at the limit', async () => {
          await expect(builderWith(defaultLimits, iso(NOW + 3650 * DAY)).build([creatorKey, recipientKey])).resolves.toBeDefined();
        });

        it('uses maxExpirationDays from limits', async () => {
          const limits = { ...defaultLimits, maxExpirationDays: 30 };

          await expect(builderWith(limits, iso(NOW + 31 * DAY)).build([creatorKey, recipientKey]))
            .rejects.toEqual(buildFailed('EXPIRATION_TOO_FAR'));
          await expect(builderWith(limits, iso(NOW + 29 * DAY)).build([creatorKey, recipientKey])).resolves.toBeDefined();
        });

        it.each([0, -5, Number.NaN])('falls back to 3650 days when maxExpirationDays is %s', async (value) => {
          const limits = { ...defaultLimits, maxExpirationDays: value };

          await expect(builderWith(limits, iso(NOW + 3000 * DAY)).build([creatorKey, recipientKey])).resolves.toBeDefined();
          await expect(builderWith(limits, iso(NOW + 3651 * DAY)).build([creatorKey, recipientKey]))
            .rejects.toEqual(buildFailed('EXPIRATION_TOO_FAR'));
        });

        it('rejects a file expiration in the past as INVALID_FILE_EXPIRATION (the server\'s code for it)', async () => {
          await expect(builderWith(defaultLimits, iso(NOW + 10 * DAY), '2026-01-01T00:00:00Z').build([creatorKey, recipientKey]))
            .rejects.toEqual(expect.objectContaining({ name: 'CapsaraError', code: 'INVALID_FILE_EXPIRATION', statusCode: 0 }));
        });

        it('rejects a file expiration after the capsa\'s as INVALID_FILE_EXPIRATION', async () => {
          await expect(builderWith(defaultLimits, iso(NOW + 10 * DAY), iso(NOW + 11 * DAY)).build([creatorKey, recipientKey]))
            .rejects.toEqual(expect.objectContaining({ name: 'CapsaraError', code: 'INVALID_FILE_EXPIRATION', statusCode: 0 }));
        });

        it('rejects a file expiration beyond the limit as INVALID_FILE_EXPIRATION with the reason FILE_EXPIRATION_TOO_FAR, before the outlives-capsa check', async () => {
          const limits = { ...defaultLimits, maxExpirationDays: 30 };

          await expect(builderWith(limits, iso(NOW + 10 * DAY), iso(NOW + 40 * DAY)).build([creatorKey, recipientKey]))
            .rejects.toEqual(
              expect.objectContaining({ name: 'CapsaraError', code: 'INVALID_FILE_EXPIRATION', statusCode: 0, details: { reason: 'FILE_EXPIRATION_TOO_FAR' } })
            );
        });

        it('rejects an invalid file expiration date at addFile with VALIDATION_ERROR (a format error is never a build reason)', () => {
          expect(() => builderWith(defaultLimits, iso(NOW + 10 * DAY), 'not a date')).toThrow(
            expect.objectContaining({ name: 'CapsaraError', code: 'VALIDATION_ERROR', statusCode: 0 })
          );
          expect(() => builderWith(defaultLimits, iso(NOW + 10 * DAY), new Date(Number.NaN))).toThrow(
            expect.objectContaining({ code: 'VALIDATION_ERROR', statusCode: 0 })
          );
        });

        it('rejects every file expiration string that is not RFC 3339 at addFile (shared vectors)', async () => {
          const realFs = await vi.importActual<typeof import('fs')>('fs');
          const { dates } = JSON.parse(
            realFs.readFileSync(new URL('../../fixtures/parity-vectors.json', import.meta.url), 'utf-8'),
          ) as ParityVectors;

          for (const text of dates.rejected) {
            expect(() => builderWith(defaultLimits, iso(NOW + 10 * DAY), text), JSON.stringify(text)).toThrow(
              expect.objectContaining({
                code: 'VALIDATION_ERROR',
                statusCode: 0,
                message: `Expiration for "a.txt" is not a valid date: ${text}. ${dates.rule}`,
              })
            );
          }
        });

        it('accepts a valid file expiration without changing the caller\'s Date', async () => {
          const fileDate = new Date(NOW + 5 * DAY + 45_000);
          const before = fileDate.toISOString();

          const built = await builderWith(defaultLimits, iso(NOW + 10 * DAY), fileDate).build([creatorKey, recipientKey]);

          expect(built.files[0]?.metadata.expiresAt).toMatch(/:00\.000Z$/);
          expect(fileDate.toISOString()).toBe(before);
        });
      });

      it('keeps RECIPIENT_KEY_NOT_FOUND as its own code', async () => {
        const builder = makeBuildableBuilder().addRecipient('party_recipient').addFile({ filename: 'a.txt', buffer: Buffer.from('a') });

        await expect(builder.build([creatorKey])).rejects.toMatchObject({ code: 'RECIPIENT_KEY_NOT_FOUND' });
      });
    });

    describe('key bundle refusals carry the suite code and the party', () => {
      function buildable(creatorPrivate: string = creatorPrivateKey): CapsaBuilder {
        return new CapsaBuilder(creatorId, creatorPrivate, defaultLimits)
          .withExpiration('2027-12-31T23:59:00Z')
          .addRecipient('party_recipient')
          .addFile({ filename: 'a.txt', buffer: Buffer.from('a') });
      }

      function keyFailure(code: 'INVALID_PUBLIC_KEY' | 'FINGERPRINT_MISMATCH' | 'INVALID_PRIVATE_KEY', partyId: string) {
        return expect.objectContaining({
          name: 'CapsaraError',
          code,
          statusCode: 0,
          message: SUITE_MESSAGES[code],
          details: { partyId },
        });
      }

      it('reports a party public key bundle with a truncated key as INVALID_PUBLIC_KEY', async () => {
        const bundle = recipientBundle.publicKeyBundle;
        const truncated: PublicKeyBundle = { ...bundle, mlKem1024PublicKey: bundle.mlKem1024PublicKey.slice(0, -4) };

        await expect(buildable().build([creatorKey, { ...recipientKey, publicKeyBundle: truncated }]))
          .rejects.toEqual(keyFailure('INVALID_PUBLIC_KEY', 'party_recipient'));
      });

      it.each([
        ['a string', 'not a bundle'],
        ['a bundle with a member missing', { suite: 'CAPSARA-PQ1', mlKem1024PublicKey: 'AAAA' }],
        ['a bundle of another suite', { ...testKeyBundle(1).publicKeyBundle, suite: 'OTHER' }],
        ['a bundle with an extra member', { ...testKeyBundle(1).publicKeyBundle, extra: 'x' }],
      ])('reports a party public key bundle that is %s as INVALID_PUBLIC_KEY', async (_label, publicKeyBundle) => {
        const recipient = { ...recipientKey, publicKeyBundle: publicKeyBundle as unknown as PublicKeyBundle };

        await expect(buildable().build([creatorKey, recipient])).rejects.toEqual(keyFailure('INVALID_PUBLIC_KEY', 'party_recipient'));
      });

      it('reports an unusable creator public key bundle with the creator as the party', async () => {
        const bundle = creatorBundle.publicKeyBundle;
        const truncated: PublicKeyBundle = { ...bundle, ecdsaP384PublicKey: bundle.ecdsaP384PublicKey.slice(0, -4) };

        await expect(buildable().build([{ ...creatorKey, publicKeyBundle: truncated }, recipientKey]))
          .rejects.toEqual(keyFailure('INVALID_PUBLIC_KEY', creatorId));
      });

      it('reports a party record that states a fingerprint its bundle does not have as FINGERPRINT_MISMATCH', async () => {
        await expect(buildable().build([creatorKey, { ...recipientKey, fingerprint: OTHER_FINGERPRINT }]))
          .rejects.toEqual(keyFailure('FINGERPRINT_MISMATCH', 'party_recipient'));
      });

      it('reports an unusable bundle before a wrong stated fingerprint', async () => {
        const bundle = recipientBundle.publicKeyBundle;
        const truncated: PublicKeyBundle = { ...bundle, mlDsa87PublicKey: bundle.mlDsa87PublicKey.slice(0, -4) };

        await expect(buildable().build([creatorKey, { ...recipientKey, publicKeyBundle: truncated, fingerprint: OTHER_FINGERPRINT }]))
          .rejects.toEqual(keyFailure('INVALID_PUBLIC_KEY', 'party_recipient'));
      });

      it.each([
        ['plain text', 'not a private key bundle'],
        ['empty', ''],
        ['a public key bundle', JSON.stringify(testKeyBundle(0).publicKeyBundle)],
        ['a private key bundle with a member removed', JSON.stringify({ ...(JSON.parse(testKeyBundle(0).privateKeyBundle) as object), mlDsa87Seed: undefined })],
      ])('reports a creator private key bundle that is %s as INVALID_PRIVATE_KEY', async (_label, creatorPrivate) => {
        await expect(buildable(creatorPrivate).build([creatorKey, recipientKey]))
          .rejects.toEqual(keyFailure('INVALID_PRIVATE_KEY', creatorId));
      });

      it('reports the creator private key bundle before any party public key bundle', async () => {
        await expect(buildable('not a private key bundle').build([creatorKey, { ...recipientKey, fingerprint: OTHER_FINGERPRINT }]))
          .rejects.toEqual(keyFailure('INVALID_PRIVATE_KEY', creatorId));
      });

      /** A builder whose recipient states a repeated actingFor value, set through the internal hook. */
      function withRepeatedActingFor(creatorPrivate: string = creatorPrivateKey): CapsaBuilder {
        return builderWithInternals(creatorId, creatorPrivate, defaultLimits, {
          recipient: { partyId: 'party_recipient', permissions: ['read'], actingFor: ['party_other', 'party_other'] },
        })
          .withExpiration('2027-12-31T23:59:00Z')
          .addFile({ filename: 'a.txt', buffer: Buffer.from('a') });
      }

      it('refuses a recipient whose actingFor names a party twice with VALIDATION_ERROR', async () => {
        await expect(withRepeatedActingFor().build([creatorKey, recipientKey])).rejects.toEqual(
          expect.objectContaining({
            name: 'CapsaraError',
            code: 'VALIDATION_ERROR',
            statusCode: 0,
            message: VALIDATION_MESSAGES.duplicateValue,
          })
        );
      });

      it('refuses a duplicate actingFor value before looking at any key bundle', async () => {
        await expect(withRepeatedActingFor('not a private key bundle').build([creatorKey, recipientKey]))
          .rejects.toMatchObject({ code: 'VALIDATION_ERROR', statusCode: 0, message: VALIDATION_MESSAGES.duplicateValue });
      });

      it('writes one actingFor value for a delegate whose record names the recipient twice', async () => {
        const delegate = testPartyKey('party_delegate', 2, ['party_recipient', 'party_recipient']);

        const result = await buildable().build([creatorKey, recipientKey, delegate]);

        expect(result.capsa.keychain.keys.find((entry) => entry.party === 'party_delegate')?.actingFor).toEqual(['party_recipient']);
      });
    });

    describe('related packages are capsa IDs', () => {
      it('refuses a related package that is not a capsa ID with VALIDATION_ERROR', async () => {
        for (const related of ['pkg_123', 'capsa_short', `Capsa_${'A'.repeat(22)}`, `capsa_${'A'.repeat(21)}|`]) {
          const builder = makeBuildableBuilder().addRecipient('party_recipient').withSubject('related');
          builder.metadata.relatedPackages = [RELATED_CAPSA_ID, related];

          await expect(builder.build([creatorKey, recipientKey]), related).rejects.toEqual(
            expect.objectContaining({
              name: 'CapsaraError',
              code: 'VALIDATION_ERROR',
              statusCode: 0,
              message: expect.stringContaining('is not a capsa ID'),
            })
          );
        }
      });

      it('refuses a related package longer than a capsa ID with the reason RELATED_PACKAGE_TOO_LONG', async () => {
        const builder = makeBuildableBuilder().addRecipient('party_recipient').withSubject('related');
        builder.metadata.relatedPackages = [`capsa_${'A'.repeat(23)}`];

        await expect(builder.build([creatorKey, recipientKey])).rejects.toMatchObject({
          code: 'VALIDATION_ERROR',
          statusCode: 0,
          details: { reason: 'RELATED_PACKAGE_TOO_LONG' },
        });
      });

      it('accepts related packages that are capsa IDs and keeps their order', async () => {
        const other = `capsa_${'b'.repeat(20)}_-`;
        const builder = makeBuildableBuilder().addRecipient('party_recipient').withSubject('related');
        builder.metadata.relatedPackages = [RELATED_CAPSA_ID, other];

        const result = await builder.build([creatorKey, recipientKey]);

        expect(result.capsa.metadata?.relatedPackages).toEqual([RELATED_CAPSA_ID, other]);
      });
    });

    describe('a built capsa opens with the receiver', () => {
      const files = [
        { filename: 'notes.txt', content: Buffer.from('a'.repeat(600)) },
        { filename: 'raw.bin', content: Buffer.from('raw bytes'), compress: false },
      ];

      it('is opened by the recipient', async () => {
        const test = await buildTestCapsa({ structured: { claimId: 'CLM-1' }, files });
        const id = test.built.capsa.packageId;

        const opened = decryptCapsa(test.response(), recipientBundle.privateKeyBundle, { requestedId: id, partyId: test.recipientId });

        expect(opened.id).toBe(id);
        expect(opened.subject).toBe('Test subject');
        expect(opened.body).toBe('Test body');
        expect(opened.structured).toEqual({ claimId: 'CLM-1' });
        expect(opened.creatorKeyFingerprint).toBe(creatorBundle.publicKeyFingerprint);
        expect(opened.files.map((f) => f.fileId)).toEqual(test.built.capsa.files.map((f) => f.fileId));
        expect(opened._masterKey).toHaveLength(32);
      });

      it('is opened by the creator', async () => {
        const test = await buildTestCapsa({ structured: { claimId: 'CLM-1' }, files });
        const id = test.built.capsa.packageId;

        const opened = decryptCapsa(test.response(test.creatorId), creatorBundle.privateKeyBundle, { requestedId: id, partyId: test.creatorId });

        expect(opened.subject).toBe('Test subject');
        expect(opened.body).toBe('Test body');
        expect(opened.structured).toEqual({ claimId: 'CLM-1' });
        expect(opened.creatorKeyFingerprint).toBe(creatorBundle.publicKeyFingerprint);
      });

      it('is opened by a delegate of the recipient', async () => {
        const test = await buildTestCapsa({ delegates: [{ id: 'party_delegate', keyIndex: 2 }] });
        const id = test.built.capsa.packageId;

        const opened = decryptCapsa(test.response('party_delegate'), testKeyBundle(2).privateKeyBundle, {
          requestedId: id,
          partyId: 'party_delegate',
        });

        expect(opened.subject).toBe('Test subject');
        expect(opened.keychain.keys).toHaveLength(1);
        expect(opened.keychain.keys[0]).toMatchObject({ party: 'party_delegate', permissions: ['delegate'], actingFor: [test.recipientId] });
      });

      it('gives the recipient and the creator the same master key', async () => {
        const test = await buildTestCapsa();
        const id = test.built.capsa.packageId;

        const asRecipient = decryptCapsa(test.response(), recipientBundle.privateKeyBundle, { requestedId: id, partyId: test.recipientId });
        const asCreator = decryptCapsa(test.response(test.creatorId), creatorBundle.privateKeyBundle, { requestedId: id, partyId: test.creatorId });

        expect(asRecipient._masterKey.equals(asCreator._masterKey)).toBe(true);
      });

      it('opens a self-send with the creator bundle', async () => {
        const test = await buildTestCapsa({ recipientId: 'party_creator' });
        const id = test.built.capsa.packageId;

        expect(test.built.capsa.keychain.keys.map((k) => k.party)).toEqual(['party_creator']);
        expect(decryptCapsa(test.response('party_creator'), creatorBundle.privateKeyBundle, { requestedId: id }).subject).toBe('Test subject');
      });
    });

    it('should include file-level expiration when set', async () => {
      const builder = makeBuildableBuilder();
      builder.addRecipient('party_recipient');
      builder.addFile({
        filename: 'temp.txt',
        buffer: Buffer.from('content'),
        expiresAt: new Date('2027-06-15T10:30:45Z'),
      });

      const result = await builder.build([creatorKey, recipientKey]);

      // File expiration should be normalized (seconds set to 0)
      expect(result.files[0]?.metadata.expiresAt).toBeDefined();
      expect(result.files[0]?.metadata.expiresAt).toMatch(/T10:30:00/);
    });

    it('should sign with the creator key bundle: both signatures verify against it', async () => {
      const builder = makeBuildableBuilder();
      builder.addRecipient('party_recipient');
      builder.addFile({ filename: 'test.txt', buffer: Buffer.from('content') });

      const built = await builder.build([creatorKey, recipientKey]);
      const response = toResponse(built, creatorId, creatorBundle.publicKeyBundle, 'party_recipient');

      expect(verifyCreatorSignature(response, built.capsa.packageId)).toBe(creatorBundle.publicKeyFingerprint);
      // Another bundle is not the one that signed
      const otherSigningKeys = creatorSigningKeysOf(validatePublicBundle(recipientBundle.publicKeyBundle));
      expect(() => verifyCreatorSignature({ ...response, creatorSigningKeys: otherSigningKeys }, built.capsa.packageId))
        .toThrow(expect.objectContaining({ code: 'SIGNATURE_VERIFICATION_FAILED' }));
    });

    it('should skip unrelated party keys (not creator, recipient, or delegate)', async () => {
      const unrelatedKey = testPartyKey('party_unrelated', 3);

      const builder = makeBuildableBuilder();
      builder.addRecipient('party_recipient');
      builder.addFile({ filename: 'test.txt', buffer: Buffer.from('content') });

      const result = await builder.build([creatorKey, recipientKey, unrelatedKey]);

      // Should only have creator and recipient (unrelated skipped)
      expect(result.capsa.keychain.keys.length).toBe(2);
      expect(result.capsa.keychain.keys.find(k => k.party === 'party_unrelated')).toBeUndefined();
    });

    it('should give the recipient the read permission and no actingFor', async () => {
      const builder = makeBuildableBuilder();
      builder.addRecipient('party_recipient');
      builder.addFile({ filename: 'test.txt', buffer: Buffer.from('content') });

      const result = await builder.build([creatorKey, recipientKey]);

      // Recipient entry should exist with their permissions
      const recipientEntry = result.capsa.keychain.keys.find(k => k.party === 'party_recipient');
      expect(recipientEntry?.permissions).toEqual(['read']);
      expect(recipientEntry).not.toHaveProperty('actingFor');
    });

    describe('recipients and their delegates', () => {
      // Distinct parties may hold the same test bundle here: the builder binds each entry to its party
      const delegateKey = (id: string, actsFor: string[], keyIndex = 2): PartyKey => testPartyKey(id, keyIndex, actsFor);

      it('should reject build with no recipient before encrypting anything', async () => {
        const allocateIv = vi.fn(() => crypto.randomBytes(12));
        const builder = builderWithInternals(creatorId, creatorPrivateKey, defaultLimits, { allocateIv });
        builder.expiresAt = '2027-12-31T23:59:00Z';
        builder.addFile({ filename: 'test.txt', buffer: Buffer.from('content') });

        await expect(builder.build([creatorKey, recipientKey])).rejects.toThrow(
          'Capsa has no recipient. Call addRecipient() with the party this capsa is sent to.'
        );
        expect(allocateIv).not.toHaveBeenCalled();
      });

      it('should scope a delegate to the principal even when it acts for other parties', async () => {
        const builder = makeBuildableBuilder();
        builder.addRecipient('party_recipient');
        builder.addFile({ filename: 'test.txt', buffer: Buffer.from('content') });

        const result = await builder.build([
          creatorKey,
          recipientKey,
          delegateKey('party_shared_delegate', ['party_other', 'party_recipient']),
          delegateKey('party_other_delegate', ['party_other'], 3),
          delegateKey('party_creator_delegate', [creatorId], 4),
        ]);

        const keys = result.capsa.keychain.keys;
        expect(keys.map(k => k.party).sort()).toEqual(
          ['party_creator', 'party_recipient', 'party_shared_delegate'].sort()
        );
        expect(keys.find(k => k.party === 'party_shared_delegate')?.actingFor).toEqual(['party_recipient']);
      });

      it('should treat the principal as the principal even if it is a delegate of another party', async () => {
        const builder = makeBuildableBuilder();
        builder.addRecipient('party_recipient');
        builder.addFile({ filename: 'test.txt', buffer: Buffer.from('content') });

        const result = await builder.build([
          creatorKey,
          { ...recipientKey, isDelegate: ['party_other'] },
        ]);

        const entry = result.capsa.keychain.keys.find(k => k.party === 'party_recipient');
        expect(entry?.permissions).toEqual(['read']);
        expect(entry?.actingFor).toBeUndefined();
        expect(entry?.encryptedKey).toHaveLength(64);
      });

      it('should build a valid keychain for a principal and its delegates', async () => {
        const builder = makeBuildableBuilder();
        builder.addRecipient('party_recipient');
        builder.addFile({ filename: 'test.txt', buffer: Buffer.from('content') });

        const result = await builder.build([
          creatorKey,
          recipientKey,
          delegateKey('party_ams', ['party_recipient'], 2),
          delegateKey('party_rater', ['party_recipient'], 3),
        ]);

        const keys = result.capsa.keychain.keys;
        // Each party appears once
        expect(new Set(keys.map(k => k.party)).size).toBe(keys.length);
        expect(keys).toHaveLength(4);
        expect(new Set(keys.map(k => k.salt)).size).toBe(4);
        expect(new Set(keys.map(k => k.iv)).size).toBe(4);

        const principalEntry = keys.find(k => k.party === 'party_recipient');
        expect(principalEntry?.encryptedKey).toHaveLength(64);
        expect(principalEntry?.actingFor).toBeUndefined();

        const delegates = keys.filter(k => k.actingFor !== undefined);
        expect(delegates.map(k => k.party).sort()).toEqual(['party_ams', 'party_rater']);
        for (const d of delegates) {
          expect(d.permissions).toEqual(['delegate']);
          expect(d.actingFor).toEqual(['party_recipient']);
          expect(d.encryptedKey).toHaveLength(64);
          expect(d.kemCiphertext).toHaveLength(2220);
        }
      });

      it('should keep each capsa to its own principal when builders share party keys in a batch', async () => {
        // sendCapsas fetches keys once for a whole batch, so each builder sees
        // the other capsas' recipients and delegates too
        const sharedKeys: PartyKey[] = [
          creatorKey,
          recipientKey,
          testPartyKey('party_vendor', 3),
          delegateKey('party_ams', ['party_recipient'], 2),
          delegateKey('party_vendor_system', ['party_vendor'], 4),
          delegateKey('party_shared', ['party_recipient', 'party_vendor'], 5),
        ];

        const toAgent = makeBuildableBuilder().addRecipient('party_recipient');
        toAgent.addFile({ filename: 'a.txt', buffer: Buffer.from('a') });
        const toVendor = makeBuildableBuilder().addRecipient('party_vendor');
        toVendor.addFile({ filename: 'v.txt', buffer: Buffer.from('v') });

        const [agentCapsa, vendorCapsa] = await Promise.all([
          toAgent.build(sharedKeys),
          toVendor.build(sharedKeys),
        ]);

        const summarize = (keys: Array<{ party: string; actingFor?: string[] }>) =>
          Object.fromEntries(keys.map(k => [k.party, k.actingFor ?? null]));

        expect(summarize(agentCapsa!.capsa.keychain.keys)).toEqual({
          party_creator: null,
          party_recipient: null,
          party_ams: ['party_recipient'],
          party_shared: ['party_recipient'],
        });
        expect(summarize(vendorCapsa!.capsa.keychain.keys)).toEqual({
          party_creator: null,
          party_vendor: null,
          party_vendor_system: ['party_vendor'],
          party_shared: ['party_vendor'],
        });
      });

      it('should give one capsa several recipients, with one entry for a delegate they share', async () => {
        const builder = makeBuildableBuilder().addRecipients('party_recipient', 'party_vendor');
        builder.addFile({ filename: 'claim.txt', buffer: Buffer.from('claim') });

        const result = await builder.build([
          creatorKey,
          recipientKey,
          testPartyKey('party_vendor', 3),
          delegateKey('party_ams', ['party_recipient'], 2),
          delegateKey('party_shared', ['party_vendor', 'party_recipient'], 5),
          delegateKey('party_unrelated', ['party_other'], 4),
        ]);

        expect(result.capsa.keychain.keys.map(k => [k.party, k.permissions, k.actingFor ?? null])).toEqual([
          ['party_creator', [], null],
          ['party_recipient', ['read'], null],
          ['party_vendor', ['read'], null],
          ['party_ams', ['delegate'], ['party_recipient']],
          // In the order the recipients were added, not the order of the record
          ['party_shared', ['delegate'], ['party_recipient', 'party_vendor']],
        ]);
      });

      it('should write a recipient that is also a delegate of another recipient as a recipient', async () => {
        const builder = makeBuildableBuilder().addRecipients('party_recipient', 'party_ams');
        builder.addFile({ filename: 'claim.txt', buffer: Buffer.from('claim') });

        const result = await builder.build([creatorKey, recipientKey, delegateKey('party_ams', ['party_recipient'], 2)]);

        const entry = result.capsa.keychain.keys.find(k => k.party === 'party_ams');
        expect(entry?.permissions).toEqual(['read']);
        expect(entry?.actingFor).toBeUndefined();
        expect(entry?.encryptedKey).toHaveLength(64);
      });

      it('should give the creator listed among several recipients its own entry, without its delegates', async () => {
        const builder = makeBuildableBuilder().addRecipients(creatorId, 'party_recipient');
        builder.addFile({ filename: 'claim.txt', buffer: Buffer.from('claim') });

        const result = await builder.build([creatorKey, recipientKey, delegateKey('party_creator_ams', [creatorId], 2)]);

        expect(result.capsa.keychain.keys.map(k => [k.party, k.permissions])).toEqual([
          ['party_creator', []],
          ['party_recipient', ['read']],
        ]);
      });

      it('should refuse a build when a later recipient has no record', async () => {
        const builder = makeBuildableBuilder().addRecipients('party_recipient', 'party_missing');
        builder.addFile({ filename: 'claim.txt', buffer: Buffer.from('claim') });

        await expect(builder.build([creatorKey, recipientKey])).rejects.toMatchObject({
          code: 'RECIPIENT_KEY_NOT_FOUND',
          details: { partyId: 'party_missing' },
        });
      });

      it('should refuse withoutCreatorAccess when the creator is one of several recipients', async () => {
        const builder = makeBuildableBuilder().addRecipients(creatorId, 'party_recipient').withoutCreatorAccess();
        builder.addFile({ filename: 'claim.txt', buffer: Buffer.from('claim') });

        await expect(builder.build([creatorKey, recipientKey])).rejects.toMatchObject({
          code: 'VALIDATION_ERROR',
          details: { reason: 'CREATOR_IS_RECIPIENT' },
        });
      });

      it('should build a self-send with the creator as principal and its delegates', async () => {
        const builder = makeBuildableBuilder();
        builder.addRecipient(creatorId);
        builder.addFile({ filename: 'test.txt', buffer: Buffer.from('content') });

        const result = await builder.build([
          creatorKey,
          recipientKey,
          delegateKey('party_creator_ams', [creatorId], 2),
          delegateKey('party_recipient_ams', ['party_recipient'], 3),
        ]);

        const keys = result.capsa.keychain.keys;
        expect(keys.map(k => k.party).sort()).toEqual(['party_creator', 'party_creator_ams']);

        const creatorEntry = keys.find(k => k.party === creatorId);
        expect(creatorEntry?.encryptedKey).toHaveLength(64);
        expect(creatorEntry?.actingFor).toBeUndefined();

        const delegateEntry = keys.find(k => k.party === 'party_creator_ams');
        expect(delegateEntry?.permissions).toEqual(['delegate']);
        expect(delegateEntry?.actingFor).toEqual([creatorId]);
        expect(delegateEntry?.encryptedKey).toHaveLength(64);
      });

      it('should build a self-send with only the creator when it has no delegates', async () => {
        const builder = makeBuildableBuilder();
        builder.addRecipient(creatorId);
        builder.addFile({ filename: 'test.txt', buffer: Buffer.from('content') });

        const result = await builder.build([creatorKey, recipientKey]);

        const keys = result.capsa.keychain.keys;
        expect(keys).toHaveLength(1);
        expect(keys[0]?.party).toBe(creatorId);
        expect(keys[0]?.encryptedKey).toHaveLength(64);
        expect(keys[0]?.actingFor).toBeUndefined();
      });

      it('should allow the creator to be a delegate of the principal', async () => {
        const builder = makeBuildableBuilder();
        builder.addRecipient('party_recipient');
        builder.addFile({ filename: 'test.txt', buffer: Buffer.from('content') });

        const result = await builder.build([
          { ...creatorKey, isDelegate: ['party_recipient'] },
          recipientKey,
        ]);

        const creatorEntry = result.capsa.keychain.keys.find(k => k.party === creatorId);
        expect(creatorEntry?.permissions).toEqual(['delegate']);
        expect(creatorEntry?.actingFor).toEqual(['party_recipient']);
      });

      it('should build exactly two entries when the creator is the recipient delegate: the creator as a keyed delegate, then the recipient', async () => {
        const builder = makeBuildableBuilder();
        builder.addRecipient('party_recipient');
        builder.addFile({ filename: 'test.txt', buffer: Buffer.from('content') });

        const result = await builder.build([
          { ...creatorKey, isDelegate: ['party_recipient'] },
          recipientKey,
        ]);

        const keys = result.capsa.keychain.keys;
        expect(keys.map(k => k.party)).toEqual([creatorId, 'party_recipient']);

        const [creatorEntry, recipientEntry] = keys;
        expect(creatorEntry?.fingerprint).toBe(creatorBundle.publicKeyFingerprint);
        expect(creatorEntry?.permissions).toEqual(['delegate']);
        expect(creatorEntry?.actingFor).toEqual(['party_recipient']);
        expect(creatorEntry?.encryptedKey).not.toBe('');
        expect(creatorEntry?.kemCiphertext).not.toBe('');

        expect(recipientEntry?.fingerprint).toBe(recipientBundle.publicKeyFingerprint);
        expect(recipientEntry?.permissions).toEqual(['read']);
        expect(recipientEntry).not.toHaveProperty('actingFor');
        expect(recipientEntry?.encryptedKey).not.toBe('');
        expect(recipientEntry?.kemCiphertext).not.toBe('');
      });

      it('should write one actingFor value for a delegate whose record names the recipient twice', async () => {
        const builder = makeBuildableBuilder();
        builder.addRecipient('party_recipient');
        builder.addFile({ filename: 'test.txt', buffer: Buffer.from('content') });

        const result = await builder.build([
          creatorKey,
          recipientKey,
          delegateKey('party_twice', ['party_recipient', 'party_recipient']),
        ]);

        const delegateEntry = result.capsa.keychain.keys.find(k => k.party === 'party_twice');
        expect(delegateEntry?.permissions).toEqual(['delegate']);
        expect(delegateEntry?.actingFor).toEqual(['party_recipient']);
      });

      it('should write one actingFor value for the creator when its record names the recipient twice', async () => {
        const builder = makeBuildableBuilder();
        builder.addRecipient('party_recipient');
        builder.addFile({ filename: 'test.txt', buffer: Buffer.from('content') });

        const result = await builder.build([
          { ...creatorKey, isDelegate: ['party_recipient', 'party_recipient'] },
          recipientKey,
        ]);

        const keys = result.capsa.keychain.keys;
        expect(keys.map(k => k.party)).toEqual([creatorId, 'party_recipient']);
        expect(keys[0]?.actingFor).toEqual(['party_recipient']);
      });

      it('should build the single plain creator entry for a self-send when the creator record names the creator as its own delegate target', async () => {
        const builder = makeBuildableBuilder();
        builder.addRecipient(creatorId);
        builder.addFile({ filename: 'test.txt', buffer: Buffer.from('content') });

        const result = await builder.build([{ ...creatorKey, isDelegate: [creatorId] }]);

        const keys = result.capsa.keychain.keys;
        expect(keys).toHaveLength(1);
        expect(keys[0]?.party).toBe(creatorId);
        expect(keys[0]?.permissions).toEqual([]);
        expect(keys[0]).not.toHaveProperty('actingFor');
        expect(keys[0]?.encryptedKey).toHaveLength(64);
        expect(keys[0]?.kemCiphertext).toHaveLength(2220);
      });

      it('should reject a keychain over the server limit', async () => {
        const builder = makeBuildableBuilder();
        builder.addRecipient('party_recipient');
        builder.addFile({ filename: 'test.txt', buffer: Buffer.from('content') });

        const delegates = Array.from({ length: 99 }, (_, i) => delegateKey(`party_d${i}`, ['party_recipient']));

        await expect(builder.build([creatorKey, recipientKey, ...delegates])).rejects.toThrow(
          /Keychain has 101 entries.*limit of 100/
        );
      });
    });

    describe('the creator entry without a record for the creator', () => {
      function sendTo(recipient: string) {
        const builder = makeBuildableBuilder();
        builder.addRecipient(recipient);
        builder.subject = 'Test Subject';
        builder.addFile({ filename: 'test.txt', buffer: Buffer.from('content') });
        return builder;
      }

      function expectCreatorEntry(entry: { party: string; permissions: string[]; encryptedKey: string; kemCiphertext: string; fingerprint: string } | undefined): void {
        expect(entry?.party).toBe(creatorId);
        expect(entry?.permissions).toEqual([]);
        expect(entry?.encryptedKey).toHaveLength(64);
        expect(entry?.kemCiphertext).toHaveLength(2220);
        expect(entry?.fingerprint).toBe(creatorBundle.publicKeyFingerprint);
      }

      it('is built from the creator\'s own private key bundle and is the first entry', async () => {
        const result = await sendTo('party_recipient').build([recipientKey]);

        const keys = result.capsa.keychain.keys;
        expect(keys.map((k) => k.party)).toEqual(['party_creator', 'party_recipient']);
        expectCreatorEntry(keys[0]);
        expect(keys[1]?.permissions).toEqual(['read']);
        expect(keys[1]?.fingerprint).toBe(recipientBundle.publicKeyFingerprint);
        expect(keys[1]?.encryptedKey).toHaveLength(64);
      });

      it('is first even when the other records are given in another order', async () => {
        const delegate = testPartyKey('party_delegate', 2, ['party_recipient']);

        const result = await sendTo('party_recipient').build([delegate, recipientKey]);

        expect(result.capsa.keychain.keys.map((k) => k.party)).toEqual(['party_creator', 'party_delegate', 'party_recipient']);
        expectCreatorEntry(result.capsa.keychain.keys[0]);
      });

      it('stands where the creator\'s record stood when there is a record, in second position', async () => {
        const result = await sendTo('party_recipient').build([recipientKey, creatorKey]);

        const keys = result.capsa.keychain.keys;
        expect(keys.map((k) => k.party)).toEqual(['party_recipient', 'party_creator']);
        expectCreatorEntry(keys[1]);
      });

      it('stands where the creator\'s record stood when there is a record, in first position', async () => {
        const result = await sendTo('party_recipient').build([creatorKey, recipientKey]);

        expect(result.capsa.keychain.keys.map((k) => k.party)).toEqual(['party_creator', 'party_recipient']);
        expectCreatorEntry(result.capsa.keychain.keys[0]);
      });

      it('is listed in recipientKeyFingerprints', async () => {
        const result = await sendTo('party_recipient').build([recipientKey, testPartyKey('party_delegate', 2, ['party_recipient'])]);

        expect(result.recipientKeyFingerprints).toEqual([
          { party: 'party_creator', fingerprint: creatorBundle.publicKeyFingerprint },
          { party: 'party_recipient', fingerprint: recipientBundle.publicKeyFingerprint },
          { party: 'party_delegate', fingerprint: testKeyBundle(2).publicKeyFingerprint },
        ]);
      });

      it('lets the creator open the capsa', async () => {
        const built = await sendTo('party_recipient').build([recipientKey]);
        const response = toResponse(built, creatorId, creatorBundle.publicKeyBundle, creatorId);

        const opened = decryptCapsa(response, creatorPrivateKey, { requestedId: built.capsa.packageId, partyId: creatorId });

        expect(opened.subject).toBe('Test Subject');
        expect(opened.keychain.keys).toHaveLength(1);
        expect(opened.keychain.keys[0]?.party).toBe(creatorId);
      });

      it('lets the recipient open the capsa and gives it the same master key as the creator', async () => {
        const built = await sendTo('party_recipient').build([recipientKey]);
        const id = built.capsa.packageId;

        const asRecipient = decryptCapsa(toResponse(built, creatorId, creatorBundle.publicKeyBundle, 'party_recipient'), recipientBundle.privateKeyBundle, {
          requestedId: id,
          partyId: 'party_recipient',
        });
        const asCreator = decryptCapsa(toResponse(built, creatorId, creatorBundle.publicKeyBundle, creatorId), creatorPrivateKey, {
          requestedId: id,
          partyId: creatorId,
        });

        expect(asRecipient.subject).toBe('Test Subject');
        expect(asRecipient._masterKey.equals(asCreator._masterKey)).toBe(true);
      });

      it.each([
        ['an empty list of records', (): PartyKey[] => []],
        ['a list without the creator', (): PartyKey[] => [recipientKey, testPartyKey('party_unrelated', 3)]],
      ])('builds a capsa sent to oneself from %s', async (_label, records) => {
        const built = await sendTo(creatorId).build(records());

        expect(built.capsa.keychain.keys).toHaveLength(1);
        expectCreatorEntry(built.capsa.keychain.keys[0]);
        expect(built.recipientKeyFingerprints).toEqual([{ party: creatorId, fingerprint: creatorBundle.publicKeyFingerprint }]);
        const response = toResponse(built, creatorId, creatorBundle.publicKeyBundle, creatorId);
        expect(decryptCapsa(response, creatorPrivateKey, { requestedId: built.capsa.packageId, partyId: creatorId }).subject).toBe('Test Subject');
      });

      it('gives a self-send with delegates the creator entry first and the delegates after it', async () => {
        const result = await sendTo(creatorId).build([testPartyKey('party_creator_ams', 2, [creatorId])]);

        const keys = result.capsa.keychain.keys;
        expect(keys.map((k) => k.party)).toEqual(['party_creator', 'party_creator_ams']);
        expectCreatorEntry(keys[0]);
        expect(keys[1]?.permissions).toEqual(['delegate']);
        expect(keys[1]?.actingFor).toEqual([creatorId]);
      });

      it.each([
        ['an empty list of records', (): PartyKey[] => []],
        ['a list with only the creator\'s record', (): PartyKey[] => [creatorKey]],
        ['a list with only other parties\' records', (): PartyKey[] => [testPartyKey('party_other', 3)]],
      ])('still refuses a recipient other than the creator with no record, for %s, with RECIPIENT_KEY_NOT_FOUND', async (_label, records) => {
        await expect(sendTo('party_recipient').build(records())).rejects.toMatchObject({
          code: 'RECIPIENT_KEY_NOT_FOUND',
          details: { partyId: 'party_recipient' },
        });
      });
    });

    it('should handle file read error from path during build', async () => {
      (fs.statSync as Mock).mockReturnValue({ size: 100 });
      (fs.readFileSync as Mock).mockImplementation(() => {
        throw new Error('File not found');
      });

      const builder = makeBuildableBuilder();
      builder.addRecipient('party_recipient');
      builder.addFile({ filename: 'missing.txt', path: '/path/to/missing.txt' });

      await expect(builder.build([creatorKey, recipientKey])).rejects.toThrow('File not found');
    });

    describe('permissions stated for the recipient (INVALID_PERMISSIONS)', () => {
      const withPermissions = (permissions: string[], actingFor?: string[]): CapsaBuilder =>
        builderWithInternals(creatorId, creatorPrivateKey, defaultLimits, {
          recipient: { partyId: 'party_recipient', permissions, ...(actingFor && { actingFor }) },
        })
          .withExpiration('2027-12-31T23:59:00Z')
          .withSubject('A subject');

      it.each([
        [['admin']],
        [['read', 'delegate']],
        [['delegate']],
        [['write']],
      ])('refuses %j with INVALID_PERMISSIONS, status 0, before any key is looked at', async (permissions) => {
        const error = await withPermissions(permissions)
          .build([creatorKey, { ...recipientKey, publicKeyBundle: 'not a bundle' as never }])
          .catch((e: unknown) => e);

        expect(error).toMatchObject({
          name: 'CapsaraError',
          code: 'INVALID_PERMISSIONS',
          statusCode: 0,
          message: 'Keychain permissions do not match the role of the entry.',
        });
      });

      it('refuses delegate permissions on a recipient that has no actingFor, and read on one that has', async () => {
        await expect(withPermissions(['read'], ['party_other']).build([creatorKey, recipientKey])).rejects.toMatchObject({
          code: 'INVALID_PERMISSIONS',
        });
      });

      it('refuses a self-send whose stated recipient permissions are outside the table', async () => {
        const builder = builderWithInternals(creatorId, creatorPrivateKey, defaultLimits, {
          recipient: { partyId: creatorId, permissions: ['admin'] },
        })
          .withExpiration('2027-12-31T23:59:00Z')
          .withSubject('A subject');

        await expect(builder.build([creatorKey])).rejects.toMatchObject({ code: 'INVALID_PERMISSIONS' });
      });

      it('reports a duplicate value first, as VALIDATION_ERROR', async () => {
        await expect(withPermissions(['read', 'read']).build([creatorKey, recipientKey])).rejects.toMatchObject({
          code: 'VALIDATION_ERROR',
          message: VALIDATION_MESSAGES.duplicateValue,
        });
      });

      it('accepts read, in any order of a one-item set, and an empty set for a delegated recipient', async () => {
        const direct = await withPermissions(['read']).build([creatorKey, recipientKey]);
        expect(direct.capsa.keychain.keys.map((entry) => entry.permissions)).toEqual([[], ['read']]);

        const delegated = await withPermissions([]).build([creatorKey, recipientKey]);
        expect(delegated.capsa.keychain.keys[1]).toMatchObject({ permissions: [], encryptedKey: '', kemCiphertext: '' });
      });
    });

    describe('withoutCreatorAccess', () => {
      const sendWithout = (): CapsaBuilder =>
        makeBuildableBuilder().addRecipient('party_recipient').withSubject('For the recipient only').withoutCreatorAccess();

      it('leaves the creator out of the keychain, and the recipient opens the signed capsa', async () => {
        const built = await sendWithout().build([creatorKey, recipientKey]);

        expect(built.capsa.keychain.keys.map((entry) => entry.party)).toEqual(['party_recipient']);
        expect(built.recipientKeyFingerprints.map((entry) => entry.party)).toEqual(['party_recipient']);
        const opened = decryptCapsa(toResponse(built, creatorId, creatorBundle.publicKeyBundle, 'party_recipient'), recipientBundle.privateKeyBundle, {
          requestedId: built.capsa.packageId,
          partyId: 'party_recipient',
        });
        expect(opened.subject).toBe('For the recipient only');
        expect(opened.creatorKeyFingerprint).toBe(creatorBundle.publicKeyFingerprint);
      });

      it('gives the sender NOT_IN_KEYCHAIN for its own capsa', async () => {
        const built = await sendWithout().build([creatorKey, recipientKey]);

        const error = (() => {
          try {
            decryptCapsa(toResponse(built, creatorId, creatorBundle.publicKeyBundle, creatorId), creatorPrivateKey, {
              requestedId: built.capsa.packageId,
              partyId: creatorId,
            });
          } catch (caught) {
            return caught;
          }
          return undefined;
        })();

        expect(error).toMatchObject({ code: 'NOT_IN_KEYCHAIN', statusCode: 0 });
      });

      it('does not use the key service record for the creator, even a bad one, and works with none', async () => {
        const badCreatorRecord: PartyKey = { ...creatorKey, fingerprint: OTHER_FINGERPRINT };

        const withBadRecord = await sendWithout().build([badCreatorRecord, recipientKey]);
        const withNoRecord = await sendWithout().build([recipientKey]);

        expect(withBadRecord.capsa.keychain.keys.map((entry) => entry.party)).toEqual(['party_recipient']);
        expect(withNoRecord.capsa.keychain.keys.map((entry) => entry.party)).toEqual(['party_recipient']);
      });

      it('leaves out the creator when it is also a delegate of the recipient', async () => {
        const creatorAsDelegate: PartyKey = { ...creatorKey, isDelegate: ['party_recipient'] };

        const built = await sendWithout().build([creatorAsDelegate, recipientKey]);

        expect(built.capsa.keychain.keys.map((entry) => entry.party)).toEqual(['party_recipient']);
      });

      it('keeps the other delegates of the recipient', async () => {
        const delegateKey = testPartyKey('party_delegate', 2, ['party_recipient']);

        const built = await sendWithout().build([creatorKey, recipientKey, delegateKey]);

        expect(built.capsa.keychain.keys.map((entry) => entry.party)).toEqual(['party_recipient', 'party_delegate']);
      });

      it('is refused on a self-send with VALIDATION_ERROR and the reason CREATOR_IS_RECIPIENT', async () => {
        const builder = makeBuildableBuilder().addRecipient(creatorId).withSubject('To myself').withoutCreatorAccess();

        await expect(builder.build([creatorKey])).rejects.toMatchObject({
          name: 'CapsaraError',
          code: 'VALIDATION_ERROR',
          statusCode: 0,
          details: { reason: 'CREATOR_IS_RECIPIENT' },
        });
      });

      it('reports invalid stated permissions on a self-send first, as INVALID_PERMISSIONS', async () => {
        const builder = builderWithInternals(creatorId, creatorPrivateKey, defaultLimits, {
          recipient: { partyId: creatorId, permissions: ['admin'] },
        })
          .withExpiration('2027-12-31T23:59:00Z')
          .withSubject('To myself')
          .withoutCreatorAccess();

        await expect(builder.build([creatorKey])).rejects.toMatchObject({ code: 'INVALID_PERMISSIONS' });
      });

      it('still has the creator entry by default', async () => {
        const built = await makeBuildableBuilder().addRecipient('party_recipient').withSubject('Default').build([creatorKey, recipientKey]);

        expect(built.capsa.keychain.keys.map((entry) => entry.party)).toEqual(['party_creator', 'party_recipient']);
      });
    });

    describe('a party twice in the records handed to the builder', () => {
      it('refuses with INVALID_RESPONSE and the repeated party in details.partyId', async () => {
        const builder = makeBuildableBuilder().addRecipient('party_recipient').withSubject('A subject');

        const error = await builder.build([creatorKey, recipientKey, recipientKey]).catch((e: unknown) => e);

        expect(error).toMatchObject({
          name: 'CapsaraError',
          code: 'INVALID_RESPONSE',
          statusCode: 0,
          details: { partyId: 'party_recipient' },
        });
      });

      it('refuses two records of one party that differ, and never picks either', async () => {
        const builder = makeBuildableBuilder().addRecipient('party_recipient').withSubject('A subject');
        const other = testPartyKey('party_recipient', 3);

        await expect(builder.build([creatorKey, recipientKey, other])).rejects.toMatchObject({
          code: 'INVALID_RESPONSE',
          details: { partyId: 'party_recipient' },
        });
        await expect(builder.build([other, creatorKey, recipientKey])).rejects.toMatchObject({ code: 'INVALID_RESPONSE' });
      });

      it('refuses a repeated record of a party that is not in the keychain', async () => {
        const builder = makeBuildableBuilder().addRecipient('party_recipient').withSubject('A subject');
        const stranger = testPartyKey('party_stranger', 3);

        await expect(builder.build([creatorKey, recipientKey, stranger, stranger])).rejects.toMatchObject({
          code: 'INVALID_RESPONSE',
          details: { partyId: 'party_stranger' },
        });
      });
    });

    describe('unpaired surrogates are refused, never substituted', () => {
      const LONE_HIGH = '\ud800';
      const LONE_LOW = '\udc00';
      const refusal = { name: 'CapsaraError', code: 'VALIDATION_ERROR', statusCode: 0 };

      it.each([LONE_HIGH, LONE_LOW])('refuses %j in a subject at withSubject', (lone) => {
        expect(() => makeBuildableBuilder().withSubject(`before ${lone} after`)).toThrow(expect.objectContaining(refusal));
      });

      it('refuses a lone surrogate in a body at withBody', () => {
        expect(() => makeBuildableBuilder().withBody(`before ${LONE_HIGH} after`)).toThrow(expect.objectContaining(refusal));
      });

      it('refuses a lone surrogate in a file name at addFile', () => {
        expect(() => makeBuildableBuilder().addFile({ filename: `report-${LONE_HIGH}.txt`, buffer: Buffer.from('a') })).toThrow(
          expect.objectContaining(refusal)
        );
      });

      it('refuses a lone surrogate in a structured member name or value, at any depth, at withStructured', () => {
        const builder = makeBuildableBuilder();
        expect(() => builder.withStructured('note', `claim ${LONE_HIGH}`)).toThrow(expect.objectContaining(refusal));
        expect(() => builder.withStructured(`key${LONE_LOW}`, 1)).toThrow(expect.objectContaining(refusal));
        expect(() => builder.withStructured({ nested: { list: ['fine', { deep: LONE_HIGH }] } })).toThrow(expect.objectContaining(refusal));
        expect(builder.structured).toEqual({});
      });

      it('refuses at build a lone surrogate written to a public property, which no setter saw', async () => {
        const builder = makeBuildableBuilder().addRecipient('party_recipient');
        builder.subject = `a ${LONE_HIGH}`;

        await expect(builder.build([creatorKey, recipientKey])).rejects.toMatchObject(refusal);
      });

      it('accepts a correctly ordered pair, and keeps it as written', async () => {
        const builder = makeBuildableBuilder().addRecipient('party_recipient').withSubject('smile \u{1F600}').withStructured({ note: '\u{1F600}' });
        const built = await builder.build([creatorKey, recipientKey]);

        const opened = decryptCapsa(toResponse({ ...built }, creatorId, creatorBundle.publicKeyBundle, creatorId), creatorPrivateKey, {
          requestedId: built.capsa.packageId,
          partyId: creatorId,
        });
        expect(opened.subject).toBe('smile \u{1F600}');
        expect(opened.structured).toEqual({ note: '\u{1F600}' });
      });
    });

    describe('structured data nested deeper than 64', () => {
      const nested = (arrays: number): Record<string, unknown> => {
        let inner: unknown = [];
        for (let level = 1; level < arrays; level++) inner = [inner];
        return { a: inner };
      };

      it('refuses 65 open arrays and objects at withStructured, with VALIDATION_ERROR and a reason', () => {
        expect(() => makeBuildableBuilder().withStructured(nested(64))).toThrow(
          expect.objectContaining({ name: 'CapsaraError', code: 'VALIDATION_ERROR', statusCode: 0, details: { reason: 'STRUCTURED_TOO_DEEP' } })
        );
        expect(() => makeBuildableBuilder().withStructured('k', nested(64))).toThrow(expect.objectContaining({ code: 'VALIDATION_ERROR' }));
      });

      it('accepts exactly 64 open', async () => {
        const builder = makeBuildableBuilder().addRecipient('party_recipient').withStructured(nested(63));

        await expect(builder.build([creatorKey, recipientKey])).resolves.toBeDefined();
      });

      it('refuses at build a deep value written to the public property', async () => {
        const builder = makeBuildableBuilder().addRecipient('party_recipient');
        builder.structured = nested(64);

        await expect(builder.build([creatorKey, recipientKey])).rejects.toMatchObject({ code: 'VALIDATION_ERROR', statusCode: 0 });
      });
    });

    describe('caps on the encrypted subject and file name are VALIDATION_ERROR with a reason', () => {
      it('reports a subject over its cap', async () => {
        const builder = makeBuildableBuilder().addRecipient('party_recipient').withSubject('a'.repeat(49_153));

        await expect(builder.build([creatorKey, recipientKey])).rejects.toEqual(
          expect.objectContaining({ name: 'CapsaraError', code: 'VALIDATION_ERROR', statusCode: 0, details: { reason: 'SUBJECT_TOO_LARGE' } })
        );
      });

      it('reports a file name over its cap', async () => {
        const builder = makeBuildableBuilder()
          .addRecipient('party_recipient')
          .addFile({ filename: 'n'.repeat(1_537), buffer: Buffer.from('a') });

        await expect(builder.build([creatorKey, recipientKey])).rejects.toEqual(
          expect.objectContaining({ name: 'CapsaraError', code: 'VALIDATION_ERROR', statusCode: 0, details: { reason: 'FILENAME_TOO_LONG' } })
        );
      });
    });

    describe('an empty media type is unspecified', () => {
      it('gives bytes with an empty or absent media type application/octet-stream', async () => {
        const built = await makeBuildableBuilder()
          .addRecipient('party_recipient')
          .addFile({ filename: 'report.pdf', buffer: Buffer.from('a'), mimetype: '' })
          .addFile({ filename: 'report.pdf', buffer: Buffer.from('b') })
          .build([creatorKey, recipientKey]);

        expect(built.capsa.files.map((file) => file.mimetype)).toEqual(['application/octet-stream', 'application/octet-stream']);
        // The file name of a byte input is never used for a lookup
        expect(mockLookupMimeType).not.toHaveBeenCalled();
      });

      it('looks a path up from its last segment, the file name, not from the whole path', async () => {
        mockLookupMimeType.mockReturnValue('application/pdf');
        (fs.readFileSync as Mock).mockReturnValue(Buffer.from('pdf'));
        (fs.statSync as Mock).mockReturnValue({ size: 3 });

        const built = await makeBuildableBuilder()
          .addRecipient('party_recipient')
          .addFile({ filename: 'x.pdf', path: '/some.dir/sub/report.pdf', mimetype: '' })
          .build([creatorKey, recipientKey]);

        expect(mockLookupMimeType).toHaveBeenCalledWith('report.pdf');
        expect(built.capsa.files[0]?.mimetype).toBe('application/pdf');
      });

      it('gives a path whose file name has no extension application/octet-stream, even when the name is an extension', async () => {
        mockLookupMimeType.mockReturnValue('application/pdf');
        (fs.readFileSync as Mock).mockReturnValue(Buffer.from('pdf'));
        (fs.statSync as Mock).mockReturnValue({ size: 3 });

        const built = await makeBuildableBuilder()
          .addRecipient('party_recipient')
          .addFile({ filename: 'x', path: '/some.dir/pdf' })
          .build([creatorKey, recipientKey]);

        expect(mockLookupMimeType).not.toHaveBeenCalled();
        expect(built.capsa.files[0]?.mimetype).toBe('application/octet-stream');
      });

      it('gives a path with an extension the lookup does not know application/octet-stream', async () => {
        mockLookupMimeType.mockReturnValue(false);
        (fs.readFileSync as Mock).mockReturnValue(Buffer.from('x'));
        (fs.statSync as Mock).mockReturnValue({ size: 1 });

        const built = await makeBuildableBuilder()
          .addRecipient('party_recipient')
          .addFile({ filename: 'd', path: '/dir/data.unknownext1', mimetype: '' })
          .build([creatorKey, recipientKey]);

        expect(built.capsa.files[0]?.mimetype).toBe('application/octet-stream');
      });

      it('still refuses a media type of spaces, which becomes empty only after the three steps', async () => {
        await expect(
          makeBuildableBuilder()
            .addRecipient('party_recipient')
            .addFile({ filename: 'a.txt', buffer: Buffer.from('a'), mimetype: ' ' })
            .build([creatorKey, recipientKey])
        ).rejects.toMatchObject({ code: 'BUILD_FAILED', details: { reason: 'INVALID_MIMETYPE' } });
      });
    });
  });
});
