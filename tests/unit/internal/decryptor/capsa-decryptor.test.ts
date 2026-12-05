/**
 * Tests for capsa-decryptor.ts - verifying and decrypting CAPSARA-PQ1 capsas.
 * Every capsa here is a real one: built and signed by the SDK's builder, then put in the shape
 * the server returns. A refusal is reached by editing that response.
 * @file tests/unit/internal/decryptor/capsa-decryptor.test.ts
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { CapsaBuilder, type BuiltCapsa } from '../../../../src/builder/capsa-builder.js';
import { CapsaraCapsaError } from '../../../../src/errors/capsa-error.js';
import { loadPrivateKeyBundle } from '../../../../src/internal/crypto/key-generator.js';
import {
  SUITE_MESSAGES,
  VALIDATION_MESSAGES,
  creatorSigningKeysOf,
  validatePublicBundle,
  type SuiteCode,
} from '../../../../src/internal/crypto/suite.js';
import {
  DEFAULT_MAX_DECOMPRESSED_SIZE,
  decryptCapsa,
  decryptFileBlob,
  decryptFilename,
  parseCapsaText,
  verifyCreatorSignature,
  type DecryptCapsaOptions,
  type DecryptedCapsa,
} from '../../../../src/internal/decryptor/capsa-decryptor.js';
import type { Capsa, CreatorSigningKeys, PublicKeyBundle } from '../../../../src/types/index.js';
import {
  TEST_CREATOR_ID,
  TEST_RECIPIENT_ID,
  buildTestCapsa,
  toResponse,
  tomorrow,
  type TestCapsa,
  builderWithInternals,
} from '../../../fixtures/capsas.js';
import { TEST_LIMITS, testKeyBundle, testPartyKey } from '../../../fixtures/key-bundles.js';

/** A capsa response opened up for editing into something the receiver must refuse. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Loose = Record<string, any>;

const DELEGATE_ID = 'party_delegate';
const OTHER_CAPSA_ID = `capsa_${'X'.repeat(22)}`;

const creatorKeys = testKeyBundle(0);
const recipientKeys = testKeyBundle(1);
const delegateKeys = testKeyBundle(2);
/** A valid key bundle that no capsa in this file was built for. */
const otherKeys = testKeyBundle(3);

const COMPRESSIBLE = Buffer.alloc(600, 0x61);
const RAW = Buffer.from('raw file bytes, sent without compression');
const STRUCTURED = { claimId: 'CLM-1', nested: { amount: 12.5, tags: ['a', 'b'] } };

/** Creator to recipient with one delegate, a subject, a body, structured data and two files. */
let base: TestCapsa;
let capsaId: string;

/** A fresh, independent copy of the response the server gives `partyId`. */
function responseFor(partyId: string = TEST_RECIPIENT_ID): Capsa {
  return structuredClone(base.response(partyId));
}

/** The response for `partyId` after `change` was applied to it. */
function edited(change: (capsa: Loose) => void, partyId: string = TEST_RECIPIENT_ID): Loose {
  const capsa = responseFor(partyId) as unknown as Loose;
  change(capsa);
  return capsa;
}

function privateKeyOf(partyId: string): string {
  if (partyId === TEST_CREATOR_ID) return creatorKeys.privateKeyBundle;
  if (partyId === DELEGATE_ID) return delegateKeys.privateKeyBundle;
  return recipientKeys.privateKeyBundle;
}

/** Decrypts as `partyId` with that party's own private key bundle. */
function open(capsa: unknown, partyId: string = TEST_RECIPIENT_ID): DecryptedCapsa {
  return decryptCapsa(capsa, privateKeyOf(partyId), { requestedId: capsaId, partyId });
}

function caught(run: () => unknown): CapsaraCapsaError {
  try {
    run();
  } catch (error) {
    if (error instanceof CapsaraCapsaError) return error;
    throw error;
  }
  throw new Error('expected a refusal');
}

/** The refusal of `capsa` for `partyId` (default: the recipient, with its own private key bundle). */
function refusal(capsa: unknown, partyId: string = TEST_RECIPIENT_ID, options: Pick<DecryptCapsaOptions, 'previousPrivateKeys'> = {}): CapsaraCapsaError {
  return caught(() => decryptCapsa(capsa, privateKeyOf(partyId), { requestedId: capsaId, partyId, ...options }));
}

/** One code, status 0, the capsa ID and nothing else in `details`, and the message of the code. */
function expectRefusal(
  error: CapsaraCapsaError,
  code: SuiteCode,
  message: string = SUITE_MESSAGES[code],
  id: string = capsaId,
  extraDetails: Record<string, unknown> = {}
): void {
  expect(error.name).toBe('CapsaraCapsaError');
  expect(error.code).toBe(code);
  expect(error.statusCode).toBe(0);
  expect(error.details).toEqual({ capsaId: id, ...extraDetails });
  expect(error.message).toBe(message);
}

/** Another valid base64url value of the same length: the first byte is changed. */
function otherValue(text: string): string {
  const bytes = Buffer.from(text, 'base64url');
  bytes[0] = bytes[0]! ^ 0x01;
  return bytes.toString('base64url');
}

/** What the server puts in creatorSigningKeys for a test key bundle. */
function signingKeysOf(keys: { publicKeyBundle: PublicKeyBundle }): CreatorSigningKeys {
  return creatorSigningKeysOf(validatePublicBundle(keys.publicKeyBundle));
}

function truncatedSigningKeys(): CreatorSigningKeys {
  const keys = signingKeysOf(creatorKeys);
  return { ...keys, mlDsa87PublicKey: keys.mlDsa87PublicKey.slice(0, -4) };
}

/** The encryptionKeysHash with its last hex digit changed. */
function changedHash(hash: string): string {
  return `${hash.slice(0, -1)}${hash.endsWith('0') ? '1' : '0'}`;
}

type Edit = (capsa: Loose) => void;

describe('capsa-decryptor', () => {
  beforeAll(async () => {
    base = await buildTestCapsa({
      delegates: [{ id: DELEGATE_ID, keyIndex: 2 }],
      structured: STRUCTURED,
      files: [
        { filename: 'notes.txt', content: COMPRESSIBLE, mimetype: 'text/plain' },
        { filename: 'raw.bin', content: RAW, mimetype: 'application/octet-stream', compress: false },
      ],
    });
    capsaId = base.built.capsa.packageId;
  });

  describe('decryptCapsa', () => {
    describe('a capsa that verifies is decrypted', () => {
      it.each([
        ['the recipient', TEST_RECIPIENT_ID],
        ['the creator', TEST_CREATOR_ID],
        ['a delegate', DELEGATE_ID],
      ])('opens for %s with its own private key bundle', (_label, partyId) => {
        const result = open(responseFor(partyId), partyId);

        expect(result.id).toBe(capsaId);
        expect(result.creator).toBe(TEST_CREATOR_ID);
        expect(result.subject).toBe('Test subject');
        expect(result.body).toBe('Test body');
        expect(result.structured).toEqual(STRUCTURED);
        expect(result.creatorKeyFingerprint).toBe(creatorKeys.publicKeyFingerprint);
        expect(result.keychain.keys).toHaveLength(1);
        expect(result.keychain.keys[0]!.party).toBe(partyId);
      });

      it('gives every party the same 32-byte master key', () => {
        const keys = [TEST_RECIPIENT_ID, TEST_CREATOR_ID, DELEGATE_ID].map((partyId) => open(responseFor(partyId), partyId)._masterKey);

        expect(keys[0]).toHaveLength(32);
        expect(keys[1]!.equals(keys[0]!)).toBe(true);
        expect(keys[2]!.equals(keys[0]!)).toBe(true);
      });

      it('opens for a party through the entry of the delegate that acts for it', () => {
        // The response holds the delegate's entry; the caller names the party it acts for
        const result = decryptCapsa(responseFor(DELEGATE_ID), delegateKeys.privateKeyBundle, {
          requestedId: capsaId,
          partyId: TEST_RECIPIENT_ID,
        });

        expect(result.subject).toBe('Test subject');
        expect(result.keychain.keys[0]).toMatchObject({ party: DELEGATE_ID, permissions: ['delegate'], actingFor: [TEST_RECIPIENT_ID] });
      });

      it('uses the only entry when no party ID is given', () => {
        const result = decryptCapsa(responseFor(), recipientKeys.privateKeyBundle, { requestedId: capsaId });

        expect(result.subject).toBe('Test subject');
      });

      it('accepts a private key bundle that is already loaded', () => {
        const loaded = loadPrivateKeyBundle(recipientKeys.privateKeyBundle);

        const result = decryptCapsa(responseFor(), loaded, { requestedId: capsaId, partyId: TEST_RECIPIENT_ID });

        expect(result.body).toBe('Test body');
      });

      it('opens a response that holds the complete keychain, and a local capsa only through the local entry point', () => {
        const complete = edited((capsa) => {
          capsa.keychain.keys = structuredClone(base.built.capsa.keychain.keys);
        });
        const withoutDigests = edited((capsa) => {
          capsa.keychain = { keys: structuredClone(base.built.capsa.keychain.keys) };
        });

        expect(open(complete).subject).toBe('Test subject');
        expect(open(complete, TEST_CREATOR_ID).subject).toBe('Test subject');

        // Without keychain.digests the capsa is not a server response: it is refused unless the
        // caller states it is a local, complete capsa. Absence never selects the rule.
        const options = { requestedId: capsaId, partyId: TEST_RECIPIENT_ID };
        expect(caught(() => open(withoutDigests)).code).toBe('SIGNATURE_VERIFICATION_FAILED');
        expect(decryptCapsa(withoutDigests, privateKeyOf(TEST_RECIPIENT_ID), { ...options, localKeychain: true }).subject).toBe('Test subject');
        // And the local entry point refuses a capsa that states digests
        expect(caught(() => decryptCapsa(complete, privateKeyOf(TEST_RECIPIENT_ID), { ...options, localKeychain: true })).code).toBe(
          'SIGNATURE_VERIFICATION_FAILED'
        );
      });

      it('leaves subject, body and structured undefined when the capsa has none of them', async () => {
        const test = await buildTestCapsa({ subject: '', body: '', files: [{ filename: 'only.txt', content: Buffer.from('only a file') }] });
        const id = test.built.capsa.packageId;

        const result = decryptCapsa(test.response(), recipientKeys.privateKeyBundle, { requestedId: id, partyId: TEST_RECIPIENT_ID });

        expect(result.subject).toBeUndefined();
        expect(result.body).toBeUndefined();
        expect(result.structured).toBeUndefined();
        expect(result.files).toHaveLength(1);
      });

      it('treats an empty text member like a missing one', async () => {
        // A missing member and the empty string are both absent: neither is signed or decrypted
        const test = await buildTestCapsa({ body: '' });
        const capsa: Loose = test.response() as unknown as Loose;
        expect(capsa).not.toHaveProperty('encryptedBody');
        capsa.encryptedBody = '';
        capsa.bodyIV = '';
        capsa.bodyAuthTag = '';

        const result = decryptCapsa(capsa, recipientKeys.privateKeyBundle, { requestedId: test.built.capsa.packageId, partyId: TEST_RECIPIENT_ID });

        expect(result.subject).toBe('Test subject');
        expect(result.body).toBeUndefined();
      });
    });

    describe('result object', () => {
      it('should include all expected fields', () => {
        const capsa = responseFor();

        const result = open(capsa);

        expect(result.id).toBe(capsaId);
        expect(result.creator).toBe(TEST_CREATOR_ID);
        expect(result.createdAt).toBe(capsa.createdAt);
        expect(result.updatedAt).toBe(capsa.updatedAt);
        expect(result.status).toBe('active');
        expect(result.version).toBe('3.0.0');
        expect(result.suite).toBe('CAPSARA-PQ1');
        expect(result.files).toEqual(base.built.capsa.files);
        expect(result.accessControl).toEqual(base.built.capsa.accessControl);
        expect(result.keychain).toBe(capsa.keychain);
        expect(result.signatures).toEqual(base.built.capsa.signatures);
        expect(result.signatures.map((s) => s.algorithm)).toEqual(['ML-DSA-87', 'ECDSA-P384-SHA384']);
        expect(result.stats.fileCount).toBe(2);
        expect(result._encrypted).toBe(capsa);
        expect(result).not.toHaveProperty('signature');
        expect(typeof result.clearMasterKey).toBe('function');
      });

      it('reports stats.totalSize as the sum of the signed file sizes', () => {
        const sum = base.built.capsa.files.reduce((total, file) => total + file.size, 0);

        expect(open(responseFor()).stats.totalSize).toBe(sum);
        expect(sum).toBe(base.built.files[0]!.data.length + RAW.length);
      });

      it('never reads the totalSize member: a changed or missing one changes nothing', () => {
        const sum = base.built.capsa.files.reduce((total, file) => total + file.size, 0);
        const changed = edited((capsa) => {
          capsa.totalSize = sum + 1_000_000;
        });
        const missing = edited((capsa) => {
          delete capsa.totalSize;
        });

        expect(open(changed).stats.totalSize).toBe(sum);
        expect(open(missing).stats.totalSize).toBe(sum);
      });

      it('passes metadata through', async () => {
        const related = [`capsa_${'r'.repeat(22)}`];
        const test = await buildTestCapsa({ relatedPackages: related });

        const result = decryptCapsa(test.response(), recipientKeys.privateKeyBundle, {
          requestedId: test.built.capsa.packageId,
          partyId: TEST_RECIPIENT_ID,
        });

        expect(result.metadata).toEqual({ relatedPackages: related });
      });

      it('should have non-enumerable _masterKey', () => {
        const result = open(responseFor());

        // _masterKey should exist but not be enumerable
        expect(result._masterKey).toBeDefined();
        expect(result._masterKey.length).toBe(32);
        expect(Object.keys(result)).not.toContain('_masterKey');

        // Should not appear in JSON
        const json = JSON.stringify(result);
        expect(json).not.toContain('_masterKey');
      });

      it('clearMasterKey overwrites every byte of the key buffer with zero and leaves an empty buffer', () => {
        const result = open(responseFor());

        const keyBuffer = result._masterKey;
        expect(keyBuffer.length).toBe(32);
        // A real key: not already zero before the call
        expect(keyBuffer.equals(Buffer.alloc(32))).toBe(false);

        result.clearMasterKey();

        // The original 32-byte buffer was overwritten in place, with zeros and nothing else
        expect(keyBuffer.length).toBe(32);
        for (const [index, byte] of keyBuffer.entries()) {
          expect(byte, `byte ${index}`).toBe(0);
        }
        // The capsa then holds an empty buffer, not the zeroed one
        expect(Buffer.isBuffer(result._masterKey)).toBe(true);
        expect(result._masterKey.length).toBe(0);
        expect(result._masterKey).not.toBe(keyBuffer);
      });

      it('should handle clearMasterKey when already cleared', () => {
        const result = open(responseFor());

        result.clearMasterKey();
        // Should not throw when called again
        expect(() => result.clearMasterKey()).not.toThrow();
        expect(result._masterKey.length).toBe(0);
      });
    });

    describe('status mapping', () => {
      // The status is the server's own statement and is not signed: it is passed through as given
      it.each(['active', 'expired', 'soft_deleted', 'archived'])('passes the status %s through unchanged', (status) => {
        const capsa = edited((c) => {
          c.status = status;
        });

        expect(open(capsa).status).toBe(status);
      });

      it('keeps a missing status undefined instead of defaulting to active', () => {
        const capsa = edited((c) => {
          delete c.status;
        });

        expect(open(capsa).status).toBeUndefined();
      });

      it('keeps a null status null', () => {
        const capsa = edited((c) => {
          c.status = null;
        });

        expect(open(capsa).status).toBeNull();
      });
    });

    describe('the capsa is the one that was asked for', () => {
      it('refuses a capsa whose id is not the requested one', () => {
        const error = caught(() =>
          decryptCapsa(responseFor(), recipientKeys.privateKeyBundle, { requestedId: OTHER_CAPSA_ID, partyId: TEST_RECIPIENT_ID })
        );

        expectRefusal(error, 'SIGNATURE_VERIFICATION_FAILED', SUITE_MESSAGES.SIGNATURE_VERIFICATION_FAILED, OTHER_CAPSA_ID);
      });

      it('refuses a response whose id member was changed', () => {
        const capsa = edited((c) => {
          c.id = OTHER_CAPSA_ID;
        });

        expectRefusal(refusal(capsa), 'SIGNATURE_VERIFICATION_FAILED');
      });

      it('refuses when no requested id is given: there is no form that accepts whatever the capsa states', () => {
        const error = caught(() =>
          decryptCapsa(responseFor(), recipientKeys.privateKeyBundle, { partyId: TEST_RECIPIENT_ID } as unknown as DecryptCapsaOptions)
        );

        expectRefusal(error, 'SIGNATURE_VERIFICATION_FAILED');
      });

      it.each([
        ['null', null],
        ['a string', 'capsa'],
        ['an array', []],
      ])('refuses a response that is %s', (_label, received) => {
        expectRefusal(refusal(received), 'SIGNATURE_VERIFICATION_FAILED');
      });

      it('is checked before anything else', () => {
        const capsa = edited((c) => {
          delete c.version;
          delete c.creatorSigningKeys;
          c.signatures = [];
        });
        const error = caught(() => decryptCapsa(capsa, 'not a private key bundle', { requestedId: OTHER_CAPSA_ID }));

        expectRefusal(error, 'SIGNATURE_VERIFICATION_FAILED', SUITE_MESSAGES.SIGNATURE_VERIFICATION_FAILED, OTHER_CAPSA_ID);
      });
    });

    describe('earlier formats and other suites', () => {
      const cases: Array<[string, Edit]> = [
        ['has a signature member (the earlier format)', (c) => { c.signature = { algorithm: 'RS256', protected: 'p', payload: 'q', signature: 's' }; }],
        ['has no version', (c) => { delete c.version; }],
        ['has version 2.0.1', (c) => { c.version = '2.0.1'; }],
        ['has version 1.0.0', (c) => { c.version = '1.0.0'; }],
        ['has version 3.1.0', (c) => { c.version = '3.1.0'; }],
        ['has version 4.0.0', (c) => { c.version = '4.0.0'; }],
        ['has a version that is not a version', (c) => { c.version = 'three'; }],
        ['has no suite', (c) => { delete c.suite; }],
        ['has suite OTHER', (c) => { c.suite = 'OTHER'; }],
        ['has the suite name in lowercase', (c) => { c.suite = 'capsara-pq1'; }],
      ];

      it.each(cases)('refuses a capsa that %s with UNSUPPORTED_SUITE', (_label, change) => {
        expectRefusal(refusal(edited(change)), 'UNSUPPORTED_SUITE');
      });

      it.each<[string, Edit]>([
        ['a numeric version', (c) => { c.version = 3; }],
        ['a numeric suite', (c) => { c.suite = 1; }],
        ['a null version', (c) => { c.version = null; }],
      ])('refuses %s with VALIDATION_ERROR', (_label, change) => {
        expectRefusal(refusal(edited(change)), 'VALIDATION_ERROR');
      });

      it('reports an earlier format before missing creator signing keys', () => {
        const capsa = edited((c) => {
          c.version = '2.0.1';
          delete c.creatorSigningKeys;
        });

        expectRefusal(refusal(capsa), 'UNSUPPORTED_SUITE');
      });
    });

    describe('the creator signing keys', () => {
      it('refuses a capsa whose creatorSigningKeys member does not exist with SIGNATURE_KEY_MISSING', () => {
        const capsa = edited((c) => { delete c.creatorSigningKeys; });
        expectRefusal(refusal(capsa), 'SIGNATURE_KEY_MISSING');
        const error = caught(() => verifyCreatorSignature(capsa, capsaId));
        expectRefusal(error, 'SIGNATURE_KEY_MISSING');
      });

      it.each<[string, unknown]>([
        ['null', null],
        ['a string holding the keys as JSON text', JSON.stringify(signingKeysOf(creatorKeys))],
        ['a number', 7],
        ['true', true],
        ['an empty array', []],
      ])('refuses a capsa whose creatorSigningKeys is %s with INVALID_PUBLIC_KEY, in decryptCapsa and in verifyCreatorSignature', (_label, value) => {
        const capsa = edited((c) => { c.creatorSigningKeys = value; });
        expect(Object.hasOwn(capsa, 'creatorSigningKeys')).toBe(true);
        expectRefusal(refusal(capsa), 'INVALID_PUBLIC_KEY');
        expectRefusal(caught(() => verifyCreatorSignature(capsa, capsaId)), 'INVALID_PUBLIC_KEY');
      });

      it.each<[string, Edit]>([
        ['has a truncated key', (c) => { c.creatorSigningKeys = truncatedSigningKeys(); }],
        ['is a string', (c) => { c.creatorSigningKeys = JSON.stringify(signingKeysOf(creatorKeys)); }],
        ['is empty', (c) => { c.creatorSigningKeys = {}; }],
        ['has an extra member', (c) => { c.creatorSigningKeys = { ...signingKeysOf(creatorKeys), extra: 'x' }; }],
        ['has the extra member mlKem1024PublicKey', (c) => {
          c.creatorSigningKeys = { ...signingKeysOf(creatorKeys), mlKem1024PublicKey: creatorKeys.publicKeyBundle.mlKem1024PublicKey };
        }],
        ['has an extra suite member', (c) => { c.creatorSigningKeys = { ...signingKeysOf(creatorKeys), suite: 'OTHER' }; }],
        ['has an uppercase encryptionKeysHash', (c) => {
          c.creatorSigningKeys = { ...signingKeysOf(creatorKeys), encryptionKeysHash: signingKeysOf(creatorKeys).encryptionKeysHash.toUpperCase() };
        }],
        ['has an encryptionKeysHash of 63 characters', (c) => {
          c.creatorSigningKeys = { ...signingKeysOf(creatorKeys), encryptionKeysHash: signingKeysOf(creatorKeys).encryptionKeysHash.slice(0, -1) };
        }],
        ['has an encryptionKeysHash that is a number', (c) => { c.creatorSigningKeys = { ...signingKeysOf(creatorKeys), encryptionKeysHash: 7 }; }],
        ['has an ecdsaP384PublicKey that is not a valid point', (c) => {
          c.creatorSigningKeys = { ...signingKeysOf(creatorKeys), ecdsaP384PublicKey: Buffer.alloc(97, 0x04).toString('base64url') };
        }],
      ])('refuses creatorSigningKeys that %s with INVALID_PUBLIC_KEY', (_label, change) => {
        expectRefusal(refusal(edited(change)), 'INVALID_PUBLIC_KEY');
      });

      it('refuses a response that also carries a creatorKeyBundle member with INVALID_PUBLIC_KEY', () => {
        const capsa = edited((c) => { c.creatorKeyBundle = creatorKeys.publicKeyBundle; });

        expectRefusal(refusal(capsa), 'INVALID_PUBLIC_KEY');
      });

      it('refuses a response with a creatorKeyBundle and no creatorSigningKeys with INVALID_PUBLIC_KEY', () => {
        const capsa = edited((c) => {
          delete c.creatorSigningKeys;
          c.creatorKeyBundle = creatorKeys.publicKeyBundle;
        });

        expectRefusal(refusal(capsa), 'INVALID_PUBLIC_KEY');
      });

      it('reports missing creator signing keys before a bad signature set', () => {
        const capsa = edited((c) => {
          delete c.creatorSigningKeys;
          c.signatures = [];
        });

        expectRefusal(refusal(capsa), 'SIGNATURE_KEY_MISSING');
      });
    });

    describe('the signature set and its encodings', () => {
      it.each<[string, Edit]>([
        ['is missing', (c) => { delete c.signatures; }],
        ['is empty', (c) => { c.signatures = []; }],
        ['has one element', (c) => { c.signatures = [c.signatures[0]]; }],
        ['has three elements', (c) => { c.signatures = [c.signatures[0], c.signatures[1], c.signatures[1]]; }],
        ['is in the other order', (c) => { c.signatures = [c.signatures[1], c.signatures[0]]; }],
        ['has the ML-DSA-87 signature twice', (c) => { c.signatures = [c.signatures[0], c.signatures[0]]; }],
        ['has an element with an extra member', (c) => { c.signatures = [{ ...c.signatures[0], keyId: 'k1' }, c.signatures[1]]; }],
        ['has an element with no signature', (c) => { c.signatures = [{ algorithm: 'ML-DSA-87' }, c.signatures[1]]; }],
        ['names another algorithm', (c) => { c.signatures = [c.signatures[0], { ...c.signatures[1], algorithm: 'ECDSA-P256-SHA256' }]; }],
        ['has a signature that is not a string', (c) => { c.signatures = [c.signatures[0], { ...c.signatures[1], signature: 7 }]; }],
      ])('refuses a signatures member that %s with INVALID_SIGNATURE_SET', (_label, change) => {
        expectRefusal(refusal(edited(change)), 'INVALID_SIGNATURE_SET');
      });

      it.each<[string, Edit]>([
        ['an ML-DSA-87 signature one character short', (c) => {
          c.signatures = [{ ...c.signatures[0], signature: (c.signatures[0].signature as string).slice(0, -1) }, c.signatures[1]];
        }],
        ['an ECDSA signature one character short', (c) => {
          c.signatures = [c.signatures[0], { ...c.signatures[1], signature: (c.signatures[1].signature as string).slice(0, -1) }];
        }],
        ['an ECDSA signature in DER instead of raw r || s', (c) => {
          c.signatures = [c.signatures[0], { ...c.signatures[1], signature: Buffer.alloc(102, 0x30).toString('base64url') }];
        }],
        ['a signature with base64 padding', (c) => {
          c.signatures = [c.signatures[0], { ...c.signatures[1], signature: `${c.signatures[1].signature as string}=` }];
        }],
        ['an empty signature', (c) => {
          c.signatures = [{ ...c.signatures[0], signature: '' }, c.signatures[1]];
        }],
      ])('refuses %s with INVALID_SIGNATURE_ENCODING', (_label, change) => {
        expectRefusal(refusal(edited(change)), 'INVALID_SIGNATURE_ENCODING');
      });

      it('looks at the whole set before either encoding', () => {
        const capsa = edited((c) => {
          c.signatures = [{ ...c.signatures[1], signature: 'short' }, { ...c.signatures[0], signature: 'short' }];
        });

        expectRefusal(refusal(capsa), 'INVALID_SIGNATURE_SET');
      });
    });

    describe('the shape of the capsa and of each keychain entry', () => {
      const malformed = (what: string): string => `Invalid capsa: ${what}.`;
      const entry = (c: Loose): Loose => c.keychain.keys[0] as Loose;

      it.each<[string, string, Edit]>([
        ['a keyCommitment with a trailing newline', VALIDATION_MESSAGES.keyCommitment, (c) => { c.keyCommitment = `${c.keyCommitment as string}\n`; }],
        ['an uppercase keyCommitment', VALIDATION_MESSAGES.keyCommitment, (c) => { c.keyCommitment = (c.keyCommitment as string).toUpperCase(); }],
        ['no keyCommitment', VALIDATION_MESSAGES.keyCommitment, (c) => { delete c.keyCommitment; }],
        ['an uppercase entry fingerprint', malformed('a keychain entry has a malformed fingerprint'), (c) => {
          entry(c).fingerprint = (entry(c).fingerprint as string).toUpperCase();
        }],
        ['an entry with no fingerprint', malformed('a keychain entry has a malformed fingerprint'), (c) => { delete entry(c).fingerprint; }],
        ['an entry salt of the wrong length', VALIDATION_MESSAGES.salt, (c) => { entry(c).salt = Buffer.alloc(15).toString('base64url'); }],
        ['an entry salt that is not base64url', VALIDATION_MESSAGES.salt, (c) => { entry(c).salt = `${(entry(c).salt as string).slice(0, -1)}=`; }],
        ['an entry with no salt', VALIDATION_MESSAGES.salt, (c) => { delete entry(c).salt; }],
        ['a permission listed twice', VALIDATION_MESSAGES.duplicateValue, (c) => { entry(c).permissions = ['read', 'read']; }],
        ['an actingFor value listed twice', VALIDATION_MESSAGES.duplicateValue, (c) => { entry(c).actingFor = ['party_a', 'party_a']; }],
        ['a permission that is not a permission', malformed('a keychain entry has malformed permissions'), (c) => { entry(c).permissions = ['READ']; }],
        ['an entry with no kemCiphertext member', malformed('a keychain entry has no kemCiphertext string'), (c) => { delete entry(c).kemCiphertext; }],
        ['a party listed twice', VALIDATION_MESSAGES.partyTwice, (c) => { c.keychain.keys = [entry(c), structuredClone(entry(c))]; }],
        ['a keychain that is not an object', malformed('keychain is not an object'), (c) => { c.keychain = []; }],
        ['a file size of zero', VALIDATION_MESSAGES.size, (c) => { c.files[0].size = 0; }],
        ['a file size that is not an integer', VALIDATION_MESSAGES.size, (c) => { c.files[0].size = 1.5; }],
        ['a media type with a parameter', malformed('a file has a malformed mimetype'), (c) => { c.files[0].mimetype = 'text/plain; charset=utf-8'; }],
        ['a file hash in uppercase', malformed('a file has a malformed hash'), (c) => { c.files[0].hash = (c.files[0].hash as string).toUpperCase(); }],
        ['a subject IV of the wrong length', malformed('subjectIV is malformed'), (c) => { c.subjectIV = Buffer.alloc(11).toString('base64url'); }],
        ['a body that is not a string', malformed('encryptedBody is not a string'), (c) => { c.encryptedBody = 5; }],
      ])('refuses %s with VALIDATION_ERROR', (_label, message, change) => {
        expectRefusal(refusal(edited(change)), 'VALIDATION_ERROR', message);
      });

      it.each<[string, Edit]>([
        ['an entry iv of 11 bytes', (c) => { entry(c).iv = Buffer.alloc(11, 1).toString('base64url'); }],
        ['an entry iv of 16 bytes', (c) => { entry(c).iv = Buffer.alloc(16, 1).toString('base64url'); }],
        ['an empty entry iv', (c) => { entry(c).iv = ''; }],
        ['an encryptedKey of 47 bytes', (c) => { entry(c).encryptedKey = Buffer.alloc(47, 1).toString('base64url'); }],
        ['an encryptedKey of 512 bytes', (c) => { entry(c).encryptedKey = Buffer.alloc(512, 1).toString('base64url'); }],
        ['an encryptedKey one character short', (c) => { entry(c).encryptedKey = (entry(c).encryptedKey as string).slice(0, -1); }],
      ])('refuses %s with INVALID_ENCRYPTED_KEY', (_label, change) => {
        expectRefusal(refusal(edited(change)), 'INVALID_ENCRYPTED_KEY');
      });

      it.each<[string, Edit]>([
        ['a truncated kemCiphertext', (c) => { entry(c).kemCiphertext = (entry(c).kemCiphertext as string).slice(0, -4); }],
        ['a kemCiphertext of 1568 bytes (the ML-KEM part alone)', (c) => { entry(c).kemCiphertext = Buffer.alloc(1568, 1).toString('base64url'); }],
        ['a kemCiphertext with base64 padding', (c) => { entry(c).kemCiphertext = `${entry(c).kemCiphertext as string}=`; }],
      ])('refuses %s with INVALID_KEM_CIPHERTEXT', (_label, change) => {
        expectRefusal(refusal(edited(change)), 'INVALID_KEM_CIPHERTEXT');
      });

      it.each<[string, Edit]>([
        ['an empty encryptedKey beside a kemCiphertext', (c) => { entry(c).encryptedKey = ''; }],
        ['an empty kemCiphertext beside an encryptedKey', (c) => { entry(c).kemCiphertext = ''; }],
      ])('refuses %s with INVALID_KEYCHAIN', (_label, change) => {
        expectRefusal(refusal(edited(change)), 'INVALID_KEYCHAIN');
      });

      it('checks the encodings of an entry before the caller is looked up or a private key bundle is loaded', () => {
        const capsa = edited((c) => {
          entry(c).encryptedKey = Buffer.alloc(47, 1).toString('base64url');
        });
        const error = caught(() => decryptCapsa(capsa, 'not a private key bundle', { requestedId: capsaId, partyId: 'party_nobody' }));

        expectRefusal(error, 'INVALID_ENCRYPTED_KEY');
      });

      it('reports the shape of every entry before the encoding of any', () => {
        // The shape pass over the whole keychain, then the key material pass: a bad salt in the second entry wins over a bad iv in the first
        const capsa = edited((c) => {
          const keys = structuredClone(base.built.capsa.keychain.keys) as Loose[];
          keys[0]!.iv = Buffer.alloc(11, 1).toString('base64url');
          keys[1]!.salt = 'AAAA';
          c.keychain.keys = keys;
        });

        expectRefusal(refusal(capsa), 'VALIDATION_ERROR', VALIDATION_MESSAGES.salt);
      });
    });

    describe('the creator and the signatures', () => {
      // Each change gives creatorSigningKeys that no longer match the creator's registered bundle
      const signingChanges: Array<[string, Edit]> = [
        ['the creatorSigningKeys of another valid bundle', (c) => { c.creatorSigningKeys = signingKeysOf(otherKeys); }],
        ['an encryptionKeysHash with one hex digit changed', (c) => {
          const keys = c.creatorSigningKeys as CreatorSigningKeys;
          c.creatorSigningKeys = { ...keys, encryptionKeysHash: changedHash(keys.encryptionKeysHash) };
        }],
        ['an ML-DSA-87 key of another party', (c) => {
          c.creatorSigningKeys = { ...(c.creatorSigningKeys as CreatorSigningKeys), mlDsa87PublicKey: signingKeysOf(otherKeys).mlDsa87PublicKey };
        }],
        ['an ECDSA key of another party', (c) => {
          c.creatorSigningKeys = { ...(c.creatorSigningKeys as CreatorSigningKeys), ecdsaP384PublicKey: signingKeysOf(otherKeys).ecdsaP384PublicKey };
        }],
      ];

      it.each(signingChanges)('refuses %s with FINGERPRINT_MISMATCH when the creator entry is in the response', (_label, change) => {
        // The creator sees its own entry, which carries the fingerprint of the bundle that signed
        const capsa = edited(change, TEST_CREATOR_ID);

        expectRefusal(refusal(capsa, TEST_CREATOR_ID), 'FINGERPRINT_MISMATCH');
      });

      it.each(signingChanges)('refuses %s with SIGNATURE_VERIFICATION_FAILED when the caller is the recipient', (_label, change) => {
        // The recipient does not see the creator entry; the signatures do not verify under other keys
        const capsa = edited(change);

        expectRefusal(refusal(capsa), 'SIGNATURE_VERIFICATION_FAILED');
      });

      it('refuses a creator entry whose fingerprint was changed with FINGERPRINT_MISMATCH', () => {
        const capsa = edited((c) => {
          c.keychain.keys[0].fingerprint = otherKeys.publicKeyFingerprint;
        }, TEST_CREATOR_ID);

        expectRefusal(refusal(capsa, TEST_CREATOR_ID), 'FINGERPRINT_MISMATCH');
      });

      const file = (c: Loose, index = 0): Loose => c.files[index] as Loose;
      const entry = (c: Loose): Loose => c.keychain.keys[0] as Loose;

      it.each<[string, Edit]>([
        ['encryptedSubject is another value of the same length', (c) => { c.encryptedSubject = otherValue(c.encryptedSubject as string); }],
        ['subjectAuthTag is another value', (c) => { c.subjectAuthTag = otherValue(c.subjectAuthTag as string); }],
        ['bodyIV is another value', (c) => { c.bodyIV = otherValue(c.bodyIV as string); }],
        ['encryptedBody is another value', (c) => { c.encryptedBody = otherValue(c.encryptedBody as string); }],
        ['encryptedStructured is another value', (c) => { c.encryptedStructured = otherValue(c.encryptedStructured as string); }],
        ['the subject is removed', (c) => { delete c.encryptedSubject; delete c.subjectIV; delete c.subjectAuthTag; }],
        ['the subject and the body change places', (c) => {
          [c.encryptedSubject, c.encryptedBody] = [c.encryptedBody, c.encryptedSubject];
          [c.subjectIV, c.bodyIV] = [c.bodyIV, c.subjectIV];
          [c.subjectAuthTag, c.bodyAuthTag] = [c.bodyAuthTag, c.subjectAuthTag];
        }],
        ['a subject is left without its tag', (c) => { delete c.subjectAuthTag; }],
        ['a file mimetype is changed', (c) => { file(c).mimetype = 'application/pdf'; }],
        ['a file size is changed', (c) => { file(c).size = (file(c).size as number) + 1; }],
        ['a file hash is changed', (c) => { file(c).hash = '0'.repeat(64); }],
        ['a file iv is changed', (c) => { file(c).iv = otherValue(file(c).iv as string); }],
        ['a file authTag is changed', (c) => { file(c).authTag = otherValue(file(c).authTag as string); }],
        ['an encrypted file name is changed', (c) => { file(c).encryptedFilename = otherValue(file(c).encryptedFilename as string); }],
        ['a file id is changed', (c) => { file(c).fileId = 'file_AAAAAAAAAAAAAAAA.enc'; }],
        ['a compressed file loses its compression members', (c) => {
          delete file(c).compressed;
          delete file(c).compressionAlgorithm;
          delete file(c).originalSize;
        }],
        ['a file originalSize is changed', (c) => { file(c).originalSize = (file(c).originalSize as number) + 1; }],
        ['a file gains a transform', (c) => { file(c, 1).transform = 'https://example.com/t'; }],
        ['the files change places', (c) => { c.files = [c.files[1], c.files[0]]; }],
        ['a file is removed', (c) => { c.files = [c.files[0]]; }],
        ['keyCommitment is another value', (c) => { c.keyCommitment = '0'.repeat(64); }],
        ['the creator is another party', (c) => { c.creator = 'party_impostor'; }],
        ['the creator is missing', (c) => { delete c.creator; }],
        ['a related package is added', (c) => { c.metadata = { relatedPackages: [OTHER_CAPSA_ID] }; }],
        ['keychain.digests is reordered', (c) => { c.keychain.digests = [...(c.keychain.digests as string[])].reverse(); }],
        ['a digest of another entry is removed', (c) => { c.keychain.digests = (c.keychain.digests as string[]).slice(1); }],
        ['a digest is replaced', (c) => { c.keychain.digests = ['0'.repeat(64), ...(c.keychain.digests as string[]).slice(1)]; }],
        ['a digest is added', (c) => { c.keychain.digests = [...(c.keychain.digests as string[]), '0'.repeat(64)]; }],
        ['a digest is listed twice', (c) => { c.keychain.digests = [...(c.keychain.digests as string[]), (c.keychain.digests as string[])[0]]; }],
        ['keychain.digests is empty', (c) => { c.keychain.digests = []; }],
        ['keychain.digests is not an array', (c) => { c.keychain.digests = 'digests'; }],
        ['keychain.digests is removed from a filtered keychain', (c) => { delete c.keychain.digests; }],
        ['the entry permissions are another valid value', (c) => { entry(c).permissions = ['delegate']; }],
        ['the entry gains a permission', (c) => { entry(c).permissions = ['read', 'delegate']; }],
        ['the entry gains an actingFor', (c) => { entry(c).actingFor = ['party_other']; }],
        ['the entry salt is another value', (c) => { entry(c).salt = Buffer.alloc(16, 9).toString('base64url'); }],
        ['the entry party is another party', (c) => { entry(c).party = 'party_other'; }],
        ['the entry fingerprint is another fingerprint', (c) => { entry(c).fingerprint = otherKeys.publicKeyFingerprint; }],
        ['the entry kemCiphertext is another value', (c) => { entry(c).kemCiphertext = otherValue(entry(c).kemCiphertext as string); }],
        ['the ML-DSA-87 signature is another value', (c) => {
          c.signatures = [{ ...c.signatures[0], signature: otherValue(c.signatures[0].signature as string) }, c.signatures[1]];
        }],
        ['the ECDSA signature is another value', (c) => {
          c.signatures = [c.signatures[0], { ...c.signatures[1], signature: otherValue(c.signatures[1].signature as string) }];
        }],
      ])('refuses a capsa in which %s with SIGNATURE_VERIFICATION_FAILED', (_label, change) => {
        expectRefusal(refusal(edited(change)), 'SIGNATURE_VERIFICATION_FAILED');
      });

      it('refuses the signatures of another capsa by the same creator', async () => {
        const another = await buildTestCapsa();
        const capsa = edited((c) => {
          c.signatures = structuredClone(another.built.capsa.signatures);
        });

        expectRefusal(refusal(capsa), 'SIGNATURE_VERIFICATION_FAILED');
      });

      it('refuses a keychain entry moved in from another capsa for the same party', async () => {
        const another = await buildTestCapsa();
        const moved = another.response().keychain.keys[0]!;
        const capsa = edited((c) => {
          c.keychain.keys = [structuredClone(moved)];
        });

        expectRefusal(refusal(capsa), 'SIGNATURE_VERIFICATION_FAILED');
      });

      it('does not sign the entry iv and the wrapped key: a change there fails when the key is unwrapped', () => {
        // The entry digest covers the party, fingerprint, salt, KEM ciphertext, permissions and
        // actingFor; the wrapped key is authenticated by its own AES-GCM tag
        const iv = edited((c) => {
          entry(c).iv = otherValue(entry(c).iv as string);
        });
        const wrapped = edited((c) => {
          entry(c).encryptedKey = otherValue(entry(c).encryptedKey as string);
        });

        expectRefusal(refusal(iv), 'KEY_DECRYPTION_FAILED');
        expectRefusal(refusal(wrapped), 'KEY_DECRYPTION_FAILED');
      });
    });

    describe('the private key bundles', () => {
      it.each([
        ['plain text', 'not a private key bundle'],
        ['empty', ''],
        ['a public key bundle', JSON.stringify(testKeyBundle(1).publicKeyBundle)],
        ['a private key bundle of another suite', testKeyBundle(1).privateKeyBundle.replace('"CAPSARA-PQ1"', '"OTHER"')],
        ['a private key bundle with a wrong stated fingerprint', testKeyBundle(1).privateKeyBundle.replace(
          testKeyBundle(1).publicKeyFingerprint,
          testKeyBundle(3).publicKeyFingerprint
        )],
      ])('refuses a private key bundle that is %s with INVALID_PRIVATE_KEY', (_label, privateKey) => {
        const error = caught(() => decryptCapsa(responseFor(), privateKey, { requestedId: capsaId, partyId: TEST_RECIPIENT_ID }));

        expectRefusal(error, 'INVALID_PRIVATE_KEY');
      });

      it('refuses a previous private key bundle that is not a bundle, even when the current one opens the capsa', () => {
        const error = refusal(responseFor(), TEST_RECIPIENT_ID, { previousPrivateKeys: ['not a private key bundle'] });

        expectRefusal(error, 'INVALID_PRIVATE_KEY');
      });

      it('is reported after the signature checks: a bad signature and a bad private key bundle give SIGNATURE_VERIFICATION_FAILED', () => {
        const capsa = edited((c) => {
          c.encryptedSubject = otherValue(c.encryptedSubject as string);
        });
        const error = caught(() => decryptCapsa(capsa, 'not a private key bundle', { requestedId: capsaId, partyId: TEST_RECIPIENT_ID }));

        expectRefusal(error, 'SIGNATURE_VERIFICATION_FAILED');
      });

      it('is reported before the caller is looked up in the keychain', () => {
        const error = caught(() => decryptCapsa(responseFor(), 'not a private key bundle', { requestedId: capsaId, partyId: 'party_nobody' }));

        expectRefusal(error, 'INVALID_PRIVATE_KEY');
      });
    });

    describe('the caller\'s keychain entry', () => {
      it('refuses a party that is not in the keychain with NOT_IN_KEYCHAIN', () => {
        const error = caught(() =>
          decryptCapsa(responseFor(), recipientKeys.privateKeyBundle, { requestedId: capsaId, partyId: 'party_nobody' })
        );

        expectRefusal(error, 'NOT_IN_KEYCHAIN');
      });

      it('refuses the recipient when the response holds another party\'s entry', () => {
        const error = caught(() =>
          decryptCapsa(responseFor(TEST_CREATOR_ID), recipientKeys.privateKeyBundle, { requestedId: capsaId, partyId: TEST_RECIPIENT_ID })
        );

        expectRefusal(error, 'NOT_IN_KEYCHAIN');
      });

      it('refuses an empty keychain with NOT_IN_KEYCHAIN, with or without a party ID', () => {
        const capsa = edited((c) => {
          c.keychain.keys = [];
        });

        expectRefusal(refusal(capsa), 'NOT_IN_KEYCHAIN');
        expectRefusal(caught(() => decryptCapsa(capsa, recipientKeys.privateKeyBundle, { requestedId: capsaId })), 'NOT_IN_KEYCHAIN');
      });

      it('refuses to guess between several entries when no party ID is given', () => {
        const capsa = edited((c) => {
          c.keychain.keys = structuredClone(base.built.capsa.keychain.keys);
        });
        const error = caught(() => decryptCapsa(capsa, recipientKeys.privateKeyBundle, { requestedId: capsaId }));

        // No entry was chosen, so there is no fingerprint to name
        expectRefusal(error, 'PRIVATE_KEY_NOT_AVAILABLE');
        expect(error.message).toContain('addPreviousPrivateKey');
      });

      it('refuses a delegated recipient, whose entry has no key, with NO_ENCRYPTED_KEY', async () => {
        const delegated = await buildDelegatedRecipientCapsa();
        const id = delegated.capsa.packageId;
        const recipientEntry = delegated.capsa.keychain.keys.find((entry) => entry.party === TEST_RECIPIENT_ID)!;
        expect(recipientEntry).toMatchObject({ encryptedKey: '', kemCiphertext: '', permissions: [] });
        expect(recipientEntry.fingerprint).toBe(recipientKeys.publicKeyFingerprint);

        const response = toResponse(delegated, TEST_CREATOR_ID, creatorKeys.publicKeyBundle, TEST_RECIPIENT_ID);
        const error = caught(() =>
          decryptCapsa(response, recipientKeys.privateKeyBundle, { requestedId: id, partyId: TEST_RECIPIENT_ID })
        );

        expectRefusal(error, 'NO_ENCRYPTED_KEY', SUITE_MESSAGES.NO_ENCRYPTED_KEY, id);
        // Also for the single entry when no party ID is given
        expectRefusal(
          caught(() => decryptCapsa(response, recipientKeys.privateKeyBundle, { requestedId: id })),
          'NO_ENCRYPTED_KEY',
          SUITE_MESSAGES.NO_ENCRYPTED_KEY,
          id
        );
      });

      it('opens a delegated recipient\'s capsa for its delegate', async () => {
        const delegated = await buildDelegatedRecipientCapsa();
        const response = toResponse(delegated, TEST_CREATOR_ID, creatorKeys.publicKeyBundle, DELEGATE_ID);

        const result = decryptCapsa(response, delegateKeys.privateKeyBundle, { requestedId: delegated.capsa.packageId, partyId: DELEGATE_ID });

        expect(result.subject).toBe('Delegated');
      });
    });

    describe('private key bundle selection', () => {
      it('refuses a private key bundle that is not the entry\'s with PRIVATE_KEY_NOT_AVAILABLE', () => {
        const error = caught(() =>
          decryptCapsa(responseFor(), otherKeys.privateKeyBundle, { requestedId: capsaId, partyId: TEST_RECIPIENT_ID })
        );

        expectRefusal(error, 'PRIVATE_KEY_NOT_AVAILABLE', undefined, capsaId, { fingerprint: recipientKeys.publicKeyFingerprint });
        expect(error.message).toContain('addPreviousPrivateKey');
      });

      it('opens the same capsa when the right bundle is among the previous private key bundles', () => {
        const result = decryptCapsa(responseFor(), otherKeys.privateKeyBundle, {
          requestedId: capsaId,
          partyId: TEST_RECIPIENT_ID,
          previousPrivateKeys: [creatorKeys.privateKeyBundle, recipientKeys.privateKeyBundle],
        });

        expect(result.subject).toBe('Test subject');
        expect(result._masterKey).toHaveLength(32);
      });

      it('uses the current bundle when it is the entry\'s, whatever the previous ones are', () => {
        const result = decryptCapsa(responseFor(), recipientKeys.privateKeyBundle, {
          requestedId: capsaId,
          partyId: TEST_RECIPIENT_ID,
          previousPrivateKeys: [otherKeys.privateKeyBundle],
        });

        expect(result.subject).toBe('Test subject');
      });

      it('refuses when neither the current nor a previous bundle is the entry\'s', () => {
        const error = caught(() =>
          decryptCapsa(responseFor(), otherKeys.privateKeyBundle, {
            requestedId: capsaId,
            partyId: TEST_RECIPIENT_ID,
            previousPrivateKeys: [creatorKeys.privateKeyBundle, delegateKeys.privateKeyBundle],
          })
        );

        expectRefusal(error, 'PRIVATE_KEY_NOT_AVAILABLE', undefined, capsaId, { fingerprint: recipientKeys.publicKeyFingerprint });
      });

      it('does not open the recipient\'s entry with the creator\'s bundle', () => {
        const error = caught(() =>
          decryptCapsa(responseFor(), creatorKeys.privateKeyBundle, { requestedId: capsaId, partyId: TEST_RECIPIENT_ID })
        );

        expectRefusal(error, 'PRIVATE_KEY_NOT_AVAILABLE', undefined, capsaId, { fingerprint: recipientKeys.publicKeyFingerprint });
      });
    });

    describe('structured data is a JSON object', () => {
      // The builder's `structured` property is assignable, so a creator can validly sign structured
      // data that is not an object; every receiver refuses it after the signatures verified
      it.each([
        ['an array', [1, 2]],
        ['a string', 'text'],
      ])('refuses signed structured data that is %s with CONTENT_DECRYPTION_FAILED', async (_label, value) => {
        const builder = new CapsaBuilder(TEST_CREATOR_ID, creatorKeys.privateKeyBundle, TEST_LIMITS)
          .addRecipient(TEST_RECIPIENT_ID)
          .withExpiration(tomorrow())
          .withSubject('Not an object');
        builder.structured = value as unknown as Record<string, unknown>;
        const built = await builder.build([testPartyKey(TEST_CREATOR_ID, 0), testPartyKey(TEST_RECIPIENT_ID, 1)]);
        const id = built.capsa.packageId;
        expect(built.capsa.encryptedStructured).toBeDefined();

        const response = toResponse(built, TEST_CREATOR_ID, creatorKeys.publicKeyBundle, TEST_RECIPIENT_ID);
        const error = caught(() => decryptCapsa(response, recipientKeys.privateKeyBundle, { requestedId: id, partyId: TEST_RECIPIENT_ID }));

        expectRefusal(error, 'CONTENT_DECRYPTION_FAILED', SUITE_MESSAGES.CONTENT_DECRYPTION_FAILED, id);
        // The signatures themselves are good
        expect(verifyCreatorSignature(response, id)).toBe(creatorKeys.publicKeyFingerprint);
      });
    });
  });

  describe('verifyCreatorSignature', () => {
    it('returns the fingerprint of the creator key bundle the signatures verify against', () => {
      expect(verifyCreatorSignature(responseFor(), capsaId)).toBe(creatorKeys.publicKeyFingerprint);
      expect(verifyCreatorSignature(responseFor(TEST_CREATOR_ID), capsaId)).toBe(creatorKeys.publicKeyFingerprint);
      expect(verifyCreatorSignature(responseFor(DELEGATE_ID), capsaId)).toBe(creatorKeys.publicKeyFingerprint);
    });

    it('needs no private key bundle and no keychain entry of the caller', () => {
      const capsa = edited((c) => {
        c.keychain.keys = [];
      });

      expect(verifyCreatorSignature(capsa, capsaId)).toBe(creatorKeys.publicKeyFingerprint);
    });

    it.each<[string, SuiteCode, Edit]>([
      ['a changed body', 'SIGNATURE_VERIFICATION_FAILED', (c) => { c.encryptedBody = otherValue(c.encryptedBody as string); }],
      ['no creatorSigningKeys', 'SIGNATURE_KEY_MISSING', (c) => { delete c.creatorSigningKeys; }],
      ['creatorSigningKeys with a truncated key', 'INVALID_PUBLIC_KEY', (c) => { c.creatorSigningKeys = truncatedSigningKeys(); }],
      ['a creatorKeyBundle member', 'INVALID_PUBLIC_KEY', (c) => { c.creatorKeyBundle = creatorKeys.publicKeyBundle; }],
      ['the creatorSigningKeys of another bundle', 'SIGNATURE_VERIFICATION_FAILED', (c) => { c.creatorSigningKeys = signingKeysOf(otherKeys); }],
      ['one signature', 'INVALID_SIGNATURE_SET', (c) => { c.signatures = [c.signatures[0]]; }],
      ['version 2.0.1', 'UNSUPPORTED_SUITE', (c) => { c.version = '2.0.1'; }],
    ])('refuses a capsa with %s', (_label, code, change) => {
      expectRefusal(caught(() => verifyCreatorSignature(edited(change), capsaId)), code);
    });

    it('refuses a capsa that is not the requested one', () => {
      const error = caught(() => verifyCreatorSignature(responseFor(), OTHER_CAPSA_ID));

      expectRefusal(error, 'SIGNATURE_VERIFICATION_FAILED', SUITE_MESSAGES.SIGNATURE_VERIFICATION_FAILED, OTHER_CAPSA_ID);
    });
  });

  describe('parseCapsaText', () => {
    const text = (): string => JSON.stringify(responseFor());

    it('parses a response from text, a Buffer or an ArrayBuffer into a capsa that decrypts', () => {
      const json = text();
      const bytes = Buffer.from(json, 'utf-8');
      const arrayBuffer = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;

      for (const body of [json, bytes, new Uint8Array(bytes), arrayBuffer]) {
        const parsed = parseCapsaText(body, capsaId);

        expect(parsed).toEqual(responseFor());
        expect(open(parsed).subject).toBe('Test subject');
      }
    });

    it('refuses a duplicate "id" member with VALIDATION_ERROR', () => {
      const duplicate = `{"id":"${OTHER_CAPSA_ID}",${text().slice(1)}`;

      expectRefusal(caught(() => parseCapsaText(duplicate, capsaId)), 'VALIDATION_ERROR', VALIDATION_MESSAGES.duplicateMember);
      expectRefusal(caught(() => parseCapsaText(Buffer.from(duplicate), capsaId)), 'VALIDATION_ERROR', VALIDATION_MESSAGES.duplicateMember);
    });

    it('refuses a duplicate member inside a keychain entry with VALIDATION_ERROR', () => {
      const json = text();
      const duplicate = json.replace('"keys":[{', '"keys":[{"party":"party_other",');
      expect(duplicate).not.toBe(json);

      expectRefusal(caught(() => parseCapsaText(duplicate, capsaId)), 'VALIDATION_ERROR', VALIDATION_MESSAGES.duplicateMember);
    });

    it('refuses a duplicate member inside creatorSigningKeys with INVALID_PUBLIC_KEY', () => {
      const json = text();
      const duplicate = json.replace('"creatorSigningKeys":{', '"creatorSigningKeys":{"encryptionKeysHash":"00",');
      expect(duplicate).not.toBe(json);

      expectRefusal(caught(() => parseCapsaText(duplicate, capsaId)), 'INVALID_PUBLIC_KEY');
    });

    it('refuses a duplicate member inside a creatorKeyBundle member with VALIDATION_ERROR like any other object', () => {
      const duplicate = `{"creatorKeyBundle":{"suite":"a","suite":"b"},${text().slice(1)}`;

      expectRefusal(caught(() => parseCapsaText(duplicate, capsaId)), 'VALIDATION_ERROR', VALIDATION_MESSAGES.duplicateMember);
    });

    it('refuses a duplicate member inside signatures[0] with INVALID_SIGNATURE_SET', () => {
      const json = text();
      const duplicate = json.replace('"signatures":[{', '"signatures":[{"algorithm":"ML-DSA-87",');
      expect(duplicate).not.toBe(json);

      expectRefusal(caught(() => parseCapsaText(duplicate, capsaId)), 'INVALID_SIGNATURE_SET');
    });

    it('compares member names after unescaping', () => {
      const duplicate = `{"\\u0069d":"${OTHER_CAPSA_ID}",${text().slice(1)}`;

      expectRefusal(caught(() => parseCapsaText(duplicate, capsaId)), 'VALIDATION_ERROR', VALIDATION_MESSAGES.duplicateMember);
    });

    it('refuses bytes that are not valid UTF-8 with VALIDATION_ERROR', () => {
      const bytes = Buffer.concat([Buffer.from('{"id":"'), Buffer.from([0xff, 0xfe]), Buffer.from('"}')]);

      expectRefusal(caught(() => parseCapsaText(bytes, capsaId)), 'VALIDATION_ERROR', VALIDATION_MESSAGES.notWellFormed);
    });

    it('refuses an escaped unpaired surrogate in the capsa with VALIDATION_ERROR and the not-well-formed message', () => {
      const surrogate = `{"label":"\\ud800",${text().slice(1)}`;

      expectRefusal(caught(() => parseCapsaText(surrogate, capsaId)), 'VALIDATION_ERROR', VALIDATION_MESSAGES.notWellFormed);
    });

    it('throws another error, not a capsa refusal, for a body that was already parsed or is not JSON', () => {
      expect(() => parseCapsaText(responseFor(), capsaId)).toThrow(TypeError);
      expect(() => parseCapsaText('{not json', capsaId)).toThrow(SyntaxError);
    });
  });

  describe('decryptFilename', () => {
    it('decrypts the file names of a capsa with its master key', () => {
      const capsa = open(responseFor());

      const names = capsa.files.map((file) => decryptFilename(file.encryptedFilename, capsa._masterKey, file.filenameIV, file.filenameAuthTag));

      expect(names).toEqual(['notes.txt', 'raw.bin']);
    });

    it('decrypts a file name that is not ASCII', async () => {
      const test = await buildTestCapsa({ files: [{ filename: 'Schadensmeldung für Zoë.pdf', content: Buffer.from('pdf') }] });
      const capsa = decryptCapsa(test.response(), recipientKeys.privateKeyBundle, { requestedId: test.built.capsa.packageId });
      const file = capsa.files[0]!;

      expect(decryptFilename(file.encryptedFilename, capsa._masterKey, file.filenameIV, file.filenameAuthTag)).toBe('Schadensmeldung für Zoë.pdf');
    });

    const failure = 'Failed to decrypt filename: authentication failed or corrupted ciphertext';

    it('throws with another master key', () => {
      const file = open(responseFor()).files[0]!;

      expect(() => decryptFilename(file.encryptedFilename, Buffer.alloc(32, 0x42), file.filenameIV, file.filenameAuthTag)).toThrow(failure);
    });

    it('throws when the name, the IV or the tag was changed', () => {
      const capsa = open(responseFor());
      const file = capsa.files[0]!;
      const key = capsa._masterKey;

      expect(() => decryptFilename(otherValue(file.encryptedFilename), key, file.filenameIV, file.filenameAuthTag)).toThrow(failure);
      expect(() => decryptFilename(file.encryptedFilename, key, otherValue(file.filenameIV), file.filenameAuthTag)).toThrow(failure);
      expect(() => decryptFilename(file.encryptedFilename, key, file.filenameIV, otherValue(file.filenameAuthTag))).toThrow(failure);
    });

    it('throws when the tag is missing or the encodings are not strict base64url', () => {
      const capsa = open(responseFor());
      const file = capsa.files[0]!;
      const key = capsa._masterKey;

      expect(() => decryptFilename(file.encryptedFilename, key, file.filenameIV, '')).toThrow(failure);
      expect(() => decryptFilename(file.encryptedFilename, key, file.filenameIV, '   ')).toThrow(failure);
      expect(() => decryptFilename('', key, file.filenameIV, file.filenameAuthTag)).toThrow(failure);
      expect(() => decryptFilename(`${file.encryptedFilename}=`, key, file.filenameIV, file.filenameAuthTag)).toThrow(failure);
    });
  });

  describe('decryptFileBlob', () => {
    /** The verified capsa, its master key and the uploaded blob of file `index`. */
    function download(index: number): { capsa: DecryptedCapsa; file: DecryptedCapsa['files'][number]; blob: Buffer } {
      const capsa = open(responseFor());
      return { capsa, file: capsa.files[index]!, blob: Buffer.from(base.built.files[index]!.data) };
    }

    function expectFileRefusal(error: unknown, code: 'FILE_HASH_MISMATCH' | 'DOWNLOAD_FAILED', fileId: string): void {
      expect(error).toBeInstanceOf(CapsaraCapsaError);
      const refused = error as CapsaraCapsaError;
      expect(refused.code).toBe(code);
      expect(refused.statusCode).toBe(0);
      expect(refused.details).toEqual({ capsaId, fileId });
      expect(refused.message).toBe(SUITE_MESSAGES[code]);
    }

    it('built the first file gzip-compressed and the second one plain', () => {
      const [compressed, plain] = base.built.capsa.files;

      expect(compressed).toMatchObject({ compressed: true, compressionAlgorithm: 'gzip', originalSize: COMPRESSIBLE.length });
      expect(compressed!.size).toBeLessThan(COMPRESSIBLE.length);
      expect(plain!.compressed).toBeUndefined();
      expect(plain!.originalSize).toBeUndefined();
      expect(plain!.size).toBe(RAW.length);
    });

    it('decrypts and decompresses a compressed file to its content', async () => {
      const { capsa, file, blob } = download(0);

      const content = await decryptFileBlob(capsa._masterKey, file, blob, { capsaId, fileId: file.fileId });

      expect(content.equals(COMPRESSIBLE)).toBe(true);
    });

    it('decrypts a file that was sent without compression to its content', async () => {
      const { capsa, file, blob } = download(1);

      const content = await decryptFileBlob(capsa._masterKey, file, blob, { capsaId, fileId: file.fileId });

      expect(content.equals(RAW)).toBe(true);
    });

    it.each([0, 1])('refuses a blob with one flipped byte with FILE_HASH_MISMATCH (file %i)', async (index) => {
      const { capsa, file, blob } = download(index);
      blob[blob.length - 1] = blob[blob.length - 1]! ^ 0x01;

      const error: unknown = await decryptFileBlob(capsa._masterKey, file, blob, { capsaId, fileId: file.fileId }).catch((e: unknown) => e);

      expectFileRefusal(error, 'FILE_HASH_MISMATCH', file.fileId);
    });

    it('refuses a truncated blob, a longer blob and the blob of another file with FILE_HASH_MISMATCH', async () => {
      const { capsa, file, blob } = download(0);
      const context = { capsaId, fileId: file.fileId };
      const others = [blob.subarray(0, blob.length - 1), Buffer.concat([blob, Buffer.from([0])]), Buffer.from(base.built.files[1]!.data), Buffer.alloc(0)];

      for (const other of others) {
        const error: unknown = await decryptFileBlob(capsa._masterKey, file, other, context).catch((e: unknown) => e);

        expectFileRefusal(error, 'FILE_HASH_MISMATCH', file.fileId);
      }
    });

    it('refuses a compressed file whose signed originalSize is above maxDecompressedSize with DOWNLOAD_FAILED', async () => {
      const { capsa, file, blob } = download(0);

      const error: unknown = await decryptFileBlob(capsa._masterKey, file, blob, {
        capsaId,
        fileId: file.fileId,
        maxDecompressedSize: COMPRESSIBLE.length - 1,
      }).catch((e: unknown) => e);

      expectFileRefusal(error, 'DOWNLOAD_FAILED', file.fileId);
    });

    it('accepts a compressed file whose originalSize is exactly maxDecompressedSize', async () => {
      const { capsa, file, blob } = download(0);

      const content = await decryptFileBlob(capsa._masterKey, file, blob, {
        capsaId,
        fileId: file.fileId,
        maxDecompressedSize: COMPRESSIBLE.length,
      });

      expect(content).toHaveLength(COMPRESSIBLE.length);
    });

    it('does not apply maxDecompressedSize to a file that is not compressed', async () => {
      const { capsa, file, blob } = download(1);

      const content = await decryptFileBlob(capsa._masterKey, file, blob, { capsaId, fileId: file.fileId, maxDecompressedSize: 1 });

      expect(content.equals(RAW)).toBe(true);
    });

    it('has a default decompression limit of 1 GiB', () => {
      expect(DEFAULT_MAX_DECOMPRESSED_SIZE).toBe(1024 * 1024 * 1024);
    });

    it('refuses the right blob under another master key with DOWNLOAD_FAILED', async () => {
      const { file, blob } = download(1);

      const error: unknown = await decryptFileBlob(Buffer.alloc(32, 0x42), file, blob, { capsaId, fileId: file.fileId }).catch((e: unknown) => e);

      expectFileRefusal(error, 'DOWNLOAD_FAILED', file.fileId);
    });

    it.each<[string, number | undefined]>([
      ['one byte more than the content', COMPRESSIBLE.length + 1],
      ['one byte less than the content', COMPRESSIBLE.length - 1],
      ['zero', 0],
      ['missing', undefined],
    ])('refuses a compressed file whose originalSize is %s with DOWNLOAD_FAILED', async (_label, originalSize) => {
      // Not reachable through a verified capsa, whose originalSize is signed; the file step still
      // requires the output to be exactly the stated size
      const { capsa, file, blob } = download(0);

      const error: unknown = await decryptFileBlob(capsa._masterKey, { ...file, originalSize }, blob, { capsaId, fileId: file.fileId })
        .catch((e: unknown) => e);

      expectFileRefusal(error, 'DOWNLOAD_FAILED', file.fileId);
    });

    it('refuses a plain file that claims to be compressed with DOWNLOAD_FAILED', async () => {
      const { capsa, file, blob } = download(1);

      const error: unknown = await decryptFileBlob(capsa._masterKey, { ...file, compressed: true, originalSize: RAW.length }, blob, {
        capsaId,
        fileId: file.fileId,
      }).catch((e: unknown) => e);

      expectFileRefusal(error, 'DOWNLOAD_FAILED', file.fileId);
    });
  });
});

/**
 * A capsa whose recipient is a delegated recipient: its entry has no key, and a delegate that
 * acts for it has one. The public addRecipient() always grants `read`, so the recipient is set
 * through the builder's internal test hook.
 */
async function buildDelegatedRecipientCapsa(): Promise<BuiltCapsa> {
  const builder = builderWithInternals(TEST_CREATOR_ID, creatorKeys.privateKeyBundle, TEST_LIMITS, {
    recipient: { partyId: TEST_RECIPIENT_ID, permissions: [] },
  });
  builder.withExpiration(tomorrow()).withSubject('Delegated');
  return builder.build([
    testPartyKey(TEST_CREATOR_ID, 0),
    testPartyKey(TEST_RECIPIENT_ID, 1),
    testPartyKey(DELEGATE_ID, 2, [TEST_RECIPIENT_ID]),
  ]);
}
