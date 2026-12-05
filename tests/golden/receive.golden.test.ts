/// <reference types="vitest/globals" />
/**
 * Golden Unit Tests - Receive (Decryptor)
 * Tests signer key binding (creatorSigningKeys), private key bundle selection by fingerprint,
 * party not in keychain, delegated recipient no key, the signature set and its encodings,
 * keychain entry encodings, master key size, masterKey non-enumerable. Tests the decryptor
 * directly, on real CAPSARA-PQ1 capsas built and signed by the SDK's own builder.
 */

import { SUITE_MESSAGES, creatorSigningKeysOf, validatePublicBundle } from '../../src/internal/crypto/suite.js';
import { decryptCapsa, verifyCreatorSignature } from '../../src/internal/decryptor/capsa-decryptor.js';
import type { Capsa } from '../../src/types/index.js';
import { buildTestCapsa, toResponse, tomorrow, type TestCapsa, builderWithInternals } from '../fixtures/capsas.js';
import { TEST_LIMITS, testKeyBundle, testPartyKey } from '../fixtures/key-bundles.js';

const creatorKeys = testKeyBundle(0);
const recipientKeys = testKeyBundle(1);
const wrongKeys = testKeyBundle(2);

/** A capsa from creator_1 to recipient_1 with a subject, a body and one file. */
function buildCapsa(): Promise<TestCapsa> {
  return buildTestCapsa({
    creatorId: 'creator_1',
    recipientId: 'recipient_1',
    subject: 'Golden subject',
    body: 'Golden body, longer than the subject',
    files: [{ filename: 'test.txt', content: Buffer.from('test file content'), mimetype: 'text/plain' }],
  });
}

/** Another valid base64url value of the same length: the first byte is changed. */
function otherValue(text: string): string {
  const bytes = Buffer.from(text, 'base64url');
  bytes[0] = bytes[0]! ^ 0x01;
  return bytes.toString('base64url');
}

describe('Golden: Receive', () => {
  let sent: TestCapsa;
  let capsaId: string;

  /** A fresh, independent copy of the response the server gives `partyId`. */
  function responseFor(partyId = 'recipient_1'): Capsa {
    return structuredClone(sent.response(partyId));
  }

  /** Decrypts as recipient_1 with its own private key bundle. */
  function receive(capsa: unknown): ReturnType<typeof decryptCapsa> {
    return decryptCapsa(capsa, recipientKeys.privateKeyBundle, { requestedId: capsaId, partyId: 'recipient_1' });
  }

  function refused(code: keyof typeof SUITE_MESSAGES, extraDetails: Record<string, unknown> = {}): unknown {
    return expect.objectContaining({
      name: 'CapsaraCapsaError',
      code,
      statusCode: 0,
      message: SUITE_MESSAGES[code],
      details: { capsaId, ...extraDetails },
    });
  }

  beforeAll(async () => {
    sent = await buildCapsa();
    capsaId = sent.built.capsa.packageId;
  });

  describe('signed creator binding', () => {
    it('should verify a capsa signed with the creator id and its key bundle fingerprint', () => {
      expect(() => receive(responseFor())).not.toThrow();
      expect(verifyCreatorSignature(responseFor(), capsaId)).toBe(creatorKeys.publicKeyFingerprint);
      expect(receive(responseFor()).creatorKeyFingerprint).toBe(creatorKeys.publicKeyFingerprint);
    });

    it('should reject a capsa whose creator differs from the signed creator', () => {
      const capsa = { ...responseFor(), creator: 'impostor_1' };

      expect(() => receive(capsa)).toThrow(refused('SIGNATURE_VERIFICATION_FAILED'));
    });

    it('should reject a capsa that is not the one requested, even when it is validly signed', async () => {
      const another = await buildCapsa();

      expect(() => receive(another.response('recipient_1'))).toThrow(refused('SIGNATURE_VERIFICATION_FAILED'));
    });

    it('should reject a capsa whose creator signing keys are those of another valid bundle as SIGNATURE_VERIFICATION_FAILED', () => {
      // A recipient sees only its own keychain entry; the creator key fingerprint is part of what
      // was signed, so the signatures do not verify under any other keys
      const capsa = { ...responseFor(), creatorSigningKeys: creatorSigningKeysOf(validatePublicBundle(wrongKeys.publicKeyBundle)) };

      expect(() => receive(capsa)).toThrow(refused('SIGNATURE_VERIFICATION_FAILED'));
    });

    it('should reject creator signing keys that do not match the creator entry as FINGERPRINT_MISMATCH', () => {
      // The creator's own response carries the creator entry, whose fingerprint must be the
      // fingerprint computed from creatorSigningKeys, in every SDK
      const capsa = { ...responseFor('creator_1'), creatorSigningKeys: creatorSigningKeysOf(validatePublicBundle(wrongKeys.publicKeyBundle)) };

      expect(() => decryptCapsa(capsa, creatorKeys.privateKeyBundle, { requestedId: capsaId, partyId: 'creator_1' }))
        .toThrow(refused('FINGERPRINT_MISMATCH'));
    });

    // Unusable creator signing keys are INVALID_PUBLIC_KEY with one message, the same in every SDK
    it('should reject creator signing keys that are really the private key bundle', () => {
      const capsa = { ...responseFor(), creatorSigningKeys: JSON.parse(creatorKeys.privateKeyBundle) as unknown };

      expect(() => receive(capsa)).toThrow(refused('INVALID_PUBLIC_KEY'));
    });

    it('should reject creator signing keys given as text instead of an object', () => {
      const capsa = { ...responseFor(), creatorSigningKeys: JSON.stringify(creatorSigningKeysOf(validatePublicBundle(creatorKeys.publicKeyBundle))) };

      expect(() => receive(capsa)).toThrow(refused('INVALID_PUBLIC_KEY'));
    });

    it('should reject creator signing keys with an extra suite member as an invalid public key, not a key mismatch', () => {
      const keys = creatorSigningKeysOf(validatePublicBundle(creatorKeys.publicKeyBundle));
      const capsa = { ...responseFor('creator_1'), creatorSigningKeys: { ...keys, suite: 'CAPSARA-PQ2' } };

      expect(() => decryptCapsa(capsa, creatorKeys.privateKeyBundle, { requestedId: capsaId, partyId: 'creator_1' }))
        .toThrow(refused('INVALID_PUBLIC_KEY'));
    });

    it('should reject creator signing keys with a truncated key', () => {
      const keys = creatorSigningKeysOf(validatePublicBundle(creatorKeys.publicKeyBundle));
      const capsa = { ...responseFor(), creatorSigningKeys: { ...keys, ecdsaP384PublicKey: keys.ecdsaP384PublicKey.slice(0, -4) } };

      expect(() => receive(capsa)).toThrow(refused('INVALID_PUBLIC_KEY'));
    });

    it('should reject creator signing keys with a compressed P-384 point', () => {
      const keys = creatorSigningKeysOf(validatePublicBundle(creatorKeys.publicKeyBundle));
      const point = Buffer.from(keys.ecdsaP384PublicKey, 'base64url');
      const compressed = Buffer.concat([Buffer.from([0x02 + (point[96]! & 1)]), point.subarray(1, 49)]).toString('base64url');
      const capsa = { ...responseFor(), creatorSigningKeys: { ...keys, ecdsaP384PublicKey: compressed } };

      expect(() => receive(capsa)).toThrow(refused('INVALID_PUBLIC_KEY'));
    });

    it('should reject a capsa that carries the whole creator key bundle', () => {
      const capsa = { ...responseFor(), creatorKeyBundle: creatorKeys.publicKeyBundle };

      expect(() => receive(capsa)).toThrow(refused('INVALID_PUBLIC_KEY'));
    });

    it('should verify the subject and the body under their own labels', () => {
      const result = receive(responseFor());

      expect(result.subject).toBe('Golden subject');
      expect(result.body).toBe('Golden body, longer than the subject');
    });

    it('should reject a capsa whose subject and body were swapped', () => {
      const signed = responseFor();
      const capsa = {
        ...signed,
        encryptedSubject: signed.encryptedBody,
        subjectIV: signed.bodyIV,
        subjectAuthTag: signed.bodyAuthTag,
        encryptedBody: signed.encryptedSubject,
        bodyIV: signed.subjectIV,
        bodyAuthTag: signed.subjectAuthTag,
      };

      expect(() => receive(capsa)).toThrow(refused('SIGNATURE_VERIFICATION_FAILED'));
    });

    it('should reject a capsa whose subject and body IVs were swapped', () => {
      const signed = responseFor();
      const capsa = { ...signed, subjectIV: signed.bodyIV, bodyIV: signed.subjectIV };

      expect(() => receive(capsa)).toThrow(refused('SIGNATURE_VERIFICATION_FAILED'));
    });

    it('should reject a subject moved to the body', async () => {
      const subjectOnly = await buildTestCapsa({ creatorId: 'creator_1', recipientId: 'recipient_1', subject: 'Only a subject', body: '' });
      const id = subjectOnly.built.capsa.packageId;
      const { encryptedSubject, subjectIV, subjectAuthTag, ...rest } = subjectOnly.response('recipient_1');
      const capsa = { ...rest, encryptedBody: encryptedSubject, bodyIV: subjectIV, bodyAuthTag: subjectAuthTag };

      expect(() => decryptCapsa(capsa, recipientKeys.privateKeyBundle, { requestedId: id, partyId: 'recipient_1' }))
        .toThrow(expect.objectContaining({ code: 'SIGNATURE_VERIFICATION_FAILED', statusCode: 0, details: { capsaId: id } }));
    });

    it.each([
      ['a signature member', (capsa: Capsa): unknown => ({ ...capsa, signature: { algorithm: 'RS256', protected: 'p', payload: 'q', signature: 's' } })],
      ['version 1.0.0', (capsa: Capsa): unknown => ({ ...capsa, version: '1.0.0' })],
      ['version 2.0.1', (capsa: Capsa): unknown => ({ ...capsa, version: '2.0.1' })],
      ['no version', (capsa: Capsa): unknown => ({ ...capsa, version: undefined })],
      ['no suite', (capsa: Capsa): unknown => ({ ...capsa, suite: undefined })],
      ['a later version', (capsa: Capsa): unknown => ({ ...capsa, version: '3.1.0' })],
      ['another suite', (capsa: Capsa): unknown => ({ ...capsa, suite: 'OTHER' })],
    ])('should reject a capsa with %s as UNSUPPORTED_SUITE, before its signatures are looked at', (_label, change) => {
      // An earlier-format capsa and a capsa of a suite this SDK does not have give the same code
      const capsa = change({ ...responseFor(), signatures: [] });

      expect(() => receive(capsa)).toThrow(refused('UNSUPPORTED_SUITE'));
    });
  });

  it('should decrypt capsa with correct private key bundle', () => {
    const result = receive(responseFor());

    expect(result.id).toBe(capsaId);
    expect(result.status).toBe('active');
    expect(result.version).toBe('3.0.0');
    expect(result.suite).toBe('CAPSARA-PQ1');
    expect(result.files).toHaveLength(1);
    expect(result.stats).toEqual({ totalSize: 'test file content'.length, fileCount: 1 });
  });

  it('should refuse a private key bundle that does not match the keychain fingerprint', () => {
    expect(() =>
      decryptCapsa(responseFor(), wrongKeys.privateKeyBundle, { requestedId: capsaId, partyId: 'recipient_1' })
    ).toThrow(refused('PRIVATE_KEY_NOT_AVAILABLE', { fingerprint: recipientKeys.publicKeyFingerprint }));
  });

  it('should decrypt with a previous private key bundle after rotation', () => {
    const result = decryptCapsa(responseFor(), wrongKeys.privateKeyBundle, {
      requestedId: capsaId,
      partyId: 'recipient_1',
      previousPrivateKeys: [recipientKeys.privateKeyBundle],
    });

    expect(result._masterKey.length).toBe(32);
    expect(result.subject).toBe('Golden subject');
  });

  it('should refuse a private key bundle that is not a bundle as INVALID_PRIVATE_KEY', () => {
    for (const notBundle of ['', 'not a bundle', '{}', JSON.stringify(recipientKeys.publicKeyBundle)]) {
      expect(() =>
        decryptCapsa(responseFor(), notBundle, { requestedId: capsaId, partyId: 'recipient_1' })
      ).toThrow(refused('INVALID_PRIVATE_KEY'));
    }
  });

  it('should report a capsa that does not verify before a private key bundle that is not a bundle', () => {
    const capsa = responseFor();
    capsa.encryptedSubject = otherValue(capsa.encryptedSubject!);

    expect(() =>
      decryptCapsa(capsa, 'not a bundle', { requestedId: capsaId, partyId: 'recipient_1' })
    ).toThrow(refused('SIGNATURE_VERIFICATION_FAILED'));
  });

  it('should throw when party not in keychain', () => {
    expect(() =>
      decryptCapsa(responseFor(), recipientKeys.privateKeyBundle, { requestedId: capsaId, partyId: 'unknown_party' })
    ).toThrow(refused('NOT_IN_KEYCHAIN'));
  });

  it('should throw for delegated recipient with no encrypted key', async () => {
    // The recipient's entry carries no key; a delegate that acts for it holds one
    const builder = builderWithInternals('creator_1', creatorKeys.privateKeyBundle, TEST_LIMITS, {
      recipient: { partyId: 'recipient_1', permissions: [] },
    });
    builder.withExpiration(tomorrow()).withSubject('To a delegated recipient');
    const built = await builder.build([
      testPartyKey('creator_1', 0),
      testPartyKey('recipient_1', 1),
      testPartyKey('delegate_1', 2, ['recipient_1']),
    ]);
    const id = built.capsa.packageId;
    const asRecipient = toResponse(built, 'creator_1', creatorKeys.publicKeyBundle, 'recipient_1');
    const asDelegate = toResponse(built, 'creator_1', creatorKeys.publicKeyBundle, 'delegate_1');

    expect(asRecipient.keychain.keys).toEqual([expect.objectContaining({ party: 'recipient_1', encryptedKey: '', kemCiphertext: '' })]);
    expect(() =>
      decryptCapsa(asRecipient, recipientKeys.privateKeyBundle, { requestedId: id, partyId: 'recipient_1' })
    ).toThrow(expect.objectContaining({
      code: 'NO_ENCRYPTED_KEY',
      statusCode: 0,
      message: SUITE_MESSAGES.NO_ENCRYPTED_KEY,
      details: { capsaId: id },
    }));
    expect(decryptCapsa(asDelegate, wrongKeys.privateKeyBundle, { requestedId: id, partyId: 'delegate_1' }).subject)
      .toBe('To a delegated recipient');
    // The recipient is found through the delegate's entry when that is the entry it was given
    expect(decryptCapsa(asDelegate, wrongKeys.privateKeyBundle, { requestedId: id, partyId: 'recipient_1' }).subject)
      .toBe('To a delegated recipient');
  });

  it('should decrypt as the creator, checking the creator entry fingerprint', () => {
    const capsa = responseFor('creator_1');
    const result = decryptCapsa(capsa, creatorKeys.privateKeyBundle, { requestedId: capsaId, partyId: 'creator_1' });

    expect(result.id).toBe(capsaId);
    expect(capsa.keychain.keys[0]!.fingerprint).toBe(creatorKeys.publicKeyFingerprint);
    expect(result.creatorKeyFingerprint).toBe(creatorKeys.publicKeyFingerprint);
  });

  it('should use the only entry when partyId is omitted (API returns only the caller entry)', () => {
    const capsa = responseFor();
    expect(capsa.keychain.keys.map(k => k.party)).toEqual(['recipient_1']);

    expect(decryptCapsa(capsa, recipientKeys.privateKeyBundle, { requestedId: capsaId }).id).toBe(capsaId);
  });

  it('should reject a capsa without creatorSigningKeys', () => {
    const capsa = responseFor();
    delete capsa.creatorSigningKeys;

    expect(() => receive(capsa)).toThrow(refused('SIGNATURE_KEY_MISSING'));
  });

  it.each([null, 7, true, [], 'text'])('should reject a capsa whose creatorSigningKeys is present as %j with INVALID_PUBLIC_KEY', (value) => {
    const capsa = { ...responseFor(), creatorSigningKeys: value } as unknown as Capsa;

    expect(() => receive(capsa)).toThrow(refused('INVALID_PUBLIC_KEY'));
  });

  it('should reject a capsa whose data no longer matches what was signed', () => {
    const edits: Array<(capsa: Capsa) => void> = [
      (capsa) => { capsa.files[0]!.size += 1; },
      (capsa) => { capsa.files[0]!.mimetype = 'application/pdf'; },
      (capsa) => { capsa.files[0]!.hash = 'a'.repeat(64); },
      (capsa) => { capsa.encryptedBody = otherValue(capsa.encryptedBody!); },
      (capsa) => { capsa.keyCommitment = 'a'.repeat(64); },
      (capsa) => { capsa.keychain.keys[0]!.permissions = ['delegate']; },
      (capsa) => { capsa.keychain.digests = [...capsa.keychain.digests!].reverse(); },
    ];

    for (const [index, edit] of edits.entries()) {
      const capsa = responseFor();
      edit(capsa);

      expect(() => receive(capsa), `edit ${index}`).toThrow(refused('SIGNATURE_VERIFICATION_FAILED'));
    }
  });

  it('should not read the unsigned totalSize member', () => {
    const capsa = responseFor();
    capsa.totalSize += 1;

    expect(receive(capsa).stats.totalSize).toBe(capsa.files[0]!.size);
  });

  it('should require exactly an ML-DSA-87 and an ECDSA-P384-SHA384 signature, in that order', () => {
    const [mlDsa, ecdsa] = responseFor().signatures;
    const sets: unknown[] = [
      [],
      [mlDsa],
      [ecdsa],
      [ecdsa, mlDsa],
      [mlDsa, mlDsa],
      [mlDsa, ecdsa, ecdsa],
      [mlDsa, { ...ecdsa, extra: true }],
      [mlDsa, { algorithm: 'RSA-SHA256', signature: ecdsa!.signature }],
      { 0: mlDsa, 1: ecdsa },
    ];

    for (const [index, signatures] of sets.entries()) {
      expect(() => receive({ ...responseFor(), signatures }), `set ${index}`).toThrow(refused('INVALID_SIGNATURE_SET'));
    }
  });

  it('should validate the signature lengths (4627 bytes for ML-DSA-87, 96 bytes for ECDSA P-384)', () => {
    const [mlDsa, ecdsa] = responseFor().signatures;
    const short = Buffer.from('short-sig').toString('base64url');
    const sets: unknown[] = [
      [{ ...mlDsa, signature: short }, ecdsa],
      [mlDsa, { ...ecdsa, signature: short }],
      [{ ...mlDsa, signature: Buffer.alloc(4626).toString('base64url') }, ecdsa],
      [mlDsa, { ...ecdsa, signature: Buffer.alloc(97).toString('base64url') }],
      // An RSA-4096 signature of the earlier format is 512 bytes
      [mlDsa, { ...ecdsa, signature: Buffer.alloc(512).toString('base64url') }],
    ];

    for (const [index, signatures] of sets.entries()) {
      expect(() => receive({ ...responseFor(), signatures }), `set ${index}`).toThrow(refused('INVALID_SIGNATURE_ENCODING'));
    }
  });

  it('should reject a signature of the right length that is not the creator\'s', () => {
    const [mlDsa, ecdsa] = responseFor().signatures;
    const sets: unknown[] = [
      [{ ...mlDsa, signature: Buffer.alloc(4627, 0x41).toString('base64url') }, ecdsa],
      [mlDsa, { ...ecdsa, signature: Buffer.alloc(96, 0x41).toString('base64url') }],
    ];

    for (const [index, signatures] of sets.entries()) {
      expect(() => receive({ ...responseFor(), signatures }), `set ${index}`).toThrow(refused('SIGNATURE_VERIFICATION_FAILED'));
    }
  });

  it('should validate the encrypted key length is 48 bytes (a wrapped AES-256 key and its tag)', () => {
    const capsa = responseFor();
    // Tamper encrypted key to wrong length
    capsa.keychain.keys[0]!.encryptedKey = Buffer.from('short').toString('base64url');

    expect(() => receive(capsa)).toThrow(refused('INVALID_ENCRYPTED_KEY'));
  });

  it('should validate the entry IV length is 12 bytes', () => {
    const capsa = responseFor();
    capsa.keychain.keys[0]!.iv = Buffer.alloc(16, 1).toString('base64url');

    expect(() => receive(capsa)).toThrow(refused('INVALID_ENCRYPTED_KEY'));
  });

  it('should validate the KEM ciphertext length is 1665 bytes', () => {
    const capsa = responseFor();
    capsa.keychain.keys[0]!.kemCiphertext = capsa.keychain.keys[0]!.kemCiphertext.slice(0, -4);

    expect(() => receive(capsa)).toThrow(refused('INVALID_KEM_CIPHERTEXT'));
  });

  it('should refuse an entry with only one of encryptedKey and kemCiphertext', () => {
    const noKey = responseFor();
    noKey.keychain.keys[0]!.encryptedKey = '';
    const noCiphertext = responseFor();
    noCiphertext.keychain.keys[0]!.kemCiphertext = '';

    expect(() => receive(noKey)).toThrow(refused('INVALID_KEYCHAIN'));
    expect(() => receive(noCiphertext)).toThrow(refused('INVALID_KEYCHAIN'));
  });

  it('should refuse a wrapped key that was changed as KEY_DECRYPTION_FAILED', () => {
    // The wrapped key is authenticated by its own AES-GCM tag, bound to this capsa, party and bundle
    const capsa = responseFor();
    capsa.keychain.keys[0]!.encryptedKey = otherValue(capsa.keychain.keys[0]!.encryptedKey);

    expect(() => receive(capsa)).toThrow(refused('KEY_DECRYPTION_FAILED'));
  });

  it('should validate decrypted master key is 32 bytes (AES-256)', () => {
    const result = receive(responseFor());

    expect(result._masterKey.length).toBe(32);
  });

  it('should make _masterKey non-enumerable', () => {
    const result = receive(responseFor());

    // Non-enumerable: not in Object.keys or JSON.stringify
    expect(Object.keys(result)).not.toContain('_masterKey');
    const json = JSON.stringify(result);
    expect(json).not.toContain('_masterKey');

    // But still accessible directly
    expect(result._masterKey).toBeDefined();
    expect(result._masterKey.length).toBe(32);
  });

  it('should provide clearMasterKey method for secure cleanup', () => {
    const result = receive(responseFor());

    const keyBuffer = result._masterKey;
    expect(keyBuffer.length).toBe(32);
    expect(keyBuffer.equals(Buffer.alloc(32))).toBe(false);

    result.clearMasterKey();

    // The key bytes are overwritten with zeros, and the capsa holds an empty buffer
    expect(keyBuffer.equals(Buffer.alloc(32))).toBe(true);
    expect(result._masterKey.length).toBe(0);
  });
});
