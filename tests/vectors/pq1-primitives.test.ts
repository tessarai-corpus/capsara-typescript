/**
 * CAPSARA-PQ1 vectors : encodings, key bundles, the hybrid KEM,
 * the master key wrap, signatures, the key commitment, the digests and the canonical string.
 * Every vector of every file is run against the SDK's own functions.
 * @file tests/vectors/pq1-primitives.test.ts
 */

import { describe, it, expect } from 'vitest';
import { b64uStrict, hex } from '../../src/internal/crypto/bytes.js';
import { calculateKeyFingerprint, loadPrivateKeyBundle } from '../../src/internal/crypto/key-generator.js';
import { computeHash, sha256 } from '../../src/internal/crypto/primitives.js';
import { verifyCanonicalString, verifyDual } from '../../src/internal/crypto/signatures.js';
import {
  canonicalString,
  checkSignatureSet,
  combine,
  creatorSigningKeysOf,
  decapsulate,
  deriveWrapKey,
  encryptionKeysHashBytes,
  encryptionKeysInput,
  entryDigest,
  fileDigest,
  fingerprintInput,
  fingerprintOf,
  fingerprintOfSigning,
  keyCommitmentMatches,
  keyCommitmentOf,
  publicBundleOf,
  relatedDigest,
  signingKeysHashBytes,
  signingKeysInput,
  textDigest,
  unwrapMasterKey,
  validateCreatorSigningKeys,
  validatePublicBundle,
  wrapBinding,
  wrapMasterKey,
  type RawPublic,
  type TextField,
} from '../../src/internal/crypto/suite.js';
import { VECTOR_COUNTS } from '../fixtures/pq1-sdk-vector-ids.js';
import { fromHex, loadBlob, loadVectors, type Loose } from '../fixtures/pq1-vectors.js';

function vectorsOf(name: string, kind: string): Array<[string, Loose]> {
  const file = loadVectors(name);
  expect(file.kind).toBe(kind);
  expect(file.suite).toBe('CAPSARA-PQ1');
  // Every vector of the file is run, and the file has exactly the vectors of the frozen revision
  expect(file.vectors.length, name).toBe(VECTOR_COUNTS[name]);
  expect(new Set(file.vectors.map((vector: Loose) => vector.id as string)).size, name).toBe(file.vectors.length);
  return file.vectors.map((vector: Loose) => [vector.id as string, vector]);
}

describe('pq1 vectors: encoding.json', () => {
  it.each(vectorsOf('encoding', 'encoding'))('%s', (_id, vector) => {
    const decoded = b64uStrict(vector.input, vector.requiredLength);
    expect(decoded !== null).toBe(vector.valid);
    if (vector.valid) {
      expect(hex(decoded!)).toBe(vector.bytesHex);
    }
  });
});

describe('pq1 vectors: private-bundle.json', () => {
  it.each(vectorsOf('private-bundle', 'private-bundle'))('%s', (_id, vector) => {
    const loaded = loadPrivateKeyBundle(vector.privateKeyBundle);
    expect(publicBundleOf(loaded.publicKeys)).toEqual(vector.publicKeyBundle);
    expect(loaded.fingerprint).toBe(vector.fingerprint);
  });
});

describe('pq1 vectors: fingerprint.json', () => {
  it.each(vectorsOf('fingerprint', 'fingerprint'))('%s', (_id, vector) => {
    const keys = validatePublicBundle(vector.publicKeyBundle);
    expect(encryptionKeysInput(keys).length).toBe(vector.encryptionKeysInputLength);
    expect(vector.encryptionKeysInputLength).toBe(1693);
    expect(hex(encryptionKeysHashBytes(keys))).toBe(vector.encryptionKeysHash);
    expect(signingKeysInput(keys).length).toBe(vector.signingKeysInputLength);
    expect(vector.signingKeysInputLength).toBe(2717);
    expect(hex(signingKeysHashBytes(keys))).toBe(vector.signingKeysHash);
    const input = fingerprintInput(keys);
    expect(input.length).toBe(88);
    expect(hex(input)).toBe(vector.fingerprintInputHex);
    // The fingerprint computed both ways: from the whole bundle, and from creatorSigningKeys
    expect(fingerprintOf(keys)).toBe(vector.fingerprint);
    expect(creatorSigningKeysOf(keys)).toEqual(vector.creatorSigningKeys);
    expect(fingerprintOfSigning(validateCreatorSigningKeys(vector.creatorSigningKeys))).toBe(vector.fingerprint);
    expect(calculateKeyFingerprint(vector.publicKeyBundle)).toBe(vector.fingerprint);
  });
});

describe('pq1 vectors: kem-decaps.json', () => {
  it.each(vectorsOf('kem-decaps', 'kem-decaps'))('%s', (_id, vector) => {
    const ekT = fromHex(vector.ecdhP384PublicKeyHex);
    const kemCiphertext = fromHex(vector.kemCiphertextHex);
    const sharedSecret = decapsulate(fromHex(vector.mlKem1024SeedHex), fromHex(vector.ecdhP384PrivateKeyHex), ekT, kemCiphertext);
    expect(hex(sharedSecret)).toBe(vector.sharedSecretHex);
    // The stated component secrets combine to the same value (the 48-byte, zero-padded ss_T included)
    expect(fromHex(vector.ssTHex).length).toBe(48);
    expect(hex(combine(fromHex(vector.ssPqHex), fromHex(vector.ssTHex), kemCiphertext.subarray(1568), ekT))).toBe(vector.sharedSecretHex);
  });
});

describe('pq1 vectors: kem-draft-b3.json', () => {
  it.each(vectorsOf('kem-draft-b3', 'kem-draft-b3'))('%s', (_id, vector) => {
    const encapsulationKey = fromHex(vector.encapsulationKeyHex);
    expect(encapsulationKey.length).toBe(1665);
    const sharedSecret = decapsulate(
      fromHex(vector.mlKem1024SeedHex),
      fromHex(vector.ecdhP384PrivateKeyHex),
      encapsulationKey.subarray(1568),
      fromHex(vector.kemCiphertextHex)
    );
    expect(hex(sharedSecret)).toBe(vector.sharedSecretHex);
  });
});

describe('pq1 vectors: combiner.json', () => {
  it.each(vectorsOf('combiner', 'combiner'))('%s', (_id, vector) => {
    expect(fromHex(vector.combinerInputHex).length).toBe(288);
    const sharedSecret = combine(fromHex(vector.ssPqHex), fromHex(vector.ssTHex), fromHex(vector.ctTHex), fromHex(vector.ekTHex));
    expect(hex(sharedSecret)).toBe(vector.sharedSecretHex);
  });
});

describe('pq1 vectors: wrap.json', () => {
  it.each(vectorsOf('wrap', 'wrap'))('%s', (_id, vector) => {
    const binding = wrapBinding(vector.capsaId, vector.partyId, vector.fingerprint);
    expect(hex(binding)).toBe(vector.bindingHex);
    const wrapKey = deriveWrapKey(fromHex(vector.sharedSecretHex), binding);
    expect(hex(wrapKey)).toBe(vector.wrapKeyHex);
    const iv = fromHex(vector.ivHex);
    const encryptedKey = wrapMasterKey(wrapKey, iv, binding, fromHex(vector.masterKeyHex));
    expect(hex(encryptedKey)).toBe(vector.encryptedKeyHex);
    // The wire forms decode to the same bytes, and the wrapped key opens to the master key
    expect(hex(b64uStrict(vector.iv, 12)!)).toBe(vector.ivHex);
    const wire = b64uStrict(vector.encryptedKey, 48)!;
    expect(hex(wire)).toBe(vector.encryptedKeyHex);
    expect(hex(unwrapMasterKey(wrapKey, iv, binding, wire)!)).toBe(vector.masterKeyHex);
  });
});

describe('pq1 vectors: signatures.json', () => {
  it.each(vectorsOf('signatures', 'signature'))('%s', (_id, vector) => {
    const message = fromHex(vector.messageHex);
    expect(message.toString('utf-8')).toBe(vector.messageUtf8);
    // Only the two signing keys matter to verification
    const publicKeys: RawPublic = {
      mlKem: Buffer.alloc(0),
      ecdh: Buffer.alloc(0),
      mlDsa: fromHex(vector.mlDsa87PublicKeyHex),
      ecdsa: fromHex(vector.ecdsaP384PublicKeyHex),
    };
    const verdict = verifyDual(publicKeys, message, {
      mlDsa: fromHex(vector.mlDsa87SignatureHex),
      ecdsa: fromHex(vector.ecdsaP384SignatureHex),
    });
    expect(verdict).toEqual(vector.expected);
  });
});

describe('pq1 vectors: key-commitment.json', () => {
  it.each(vectorsOf('key-commitment', 'key-commitment'))('%s', (_id, vector) => {
    const masterKey = fromHex(vector.masterKeyHex);
    expect(keyCommitmentOf(masterKey, vector.capsaId)).toBe(vector.keyCommitment);
    expect(keyCommitmentMatches(masterKey, vector.capsaId, vector.keyCommitment)).toBe(true);
    masterKey[0] = masterKey[0]! ^ 1;
    expect(keyCommitmentMatches(masterKey, vector.capsaId, vector.keyCommitment)).toBe(false);
  });
});

describe('pq1 vectors: entry-digest.json', () => {
  // Unit vectors for the digest alone: computed from the members as given, without the capsa validation
  it.each(vectorsOf('entry-digest', 'entry-digest'))('%s', (_id, vector) => {
    expect(entryDigest(vector.capsaId, vector.creatorPartyId, vector.entry)).toBe(vector.entryDigest);
    expect(hex(sha256(fromHex(vector.digestInputHex)))).toBe(vector.entryDigest);
  });
});

describe('pq1 vectors: file-digest.json', () => {
  it.each(vectorsOf('file-digest', 'file-digest'))('%s', (_id, vector) => {
    expect(fileDigest(vector.file)).toBe(vector.fileDigest);
    if (vector.blob !== undefined) {
      // `hash` is the SHA-256 of the encrypted blob bytes exactly as uploaded
      const blob = loadBlob(vector.blob);
      expect(computeHash(blob)).toBe(vector.blobSha256Hex);
      expect(vector.file.hash).toBe(vector.blobSha256Hex);
      expect(blob.length).toBe(vector.file.size);
    }
  });
});

describe('pq1 vectors: text-digest.json', () => {
  it.each(vectorsOf('text-digest', 'text-digest'))('%s', (_id, vector) => {
    if (vector.field === 'related') {
      const digest = relatedDigest(vector.relatedPackages);
      expect(digest).toBe(vector.relatedDigest);
      expect(`related:${digest}`).toBe(vector.part);
      return;
    }
    const field = vector.field as TextField;
    const name = `${field.charAt(0).toUpperCase()}${field.slice(1)}`;
    const digest = textDigest(field, vector[`${field}IV`], vector[`encrypted${name}`], vector[`${field}AuthTag`]);
    expect(digest).toBe(vector.textDigest);
    expect(`${field}:${digest}`).toBe(vector.part);
  });
});

describe('pq1 vectors: canonical-string.json', () => {
  it.each(vectorsOf('canonical-string', 'canonical-string'))('%s', (_id, vector) => {
    const capsa = vector.capsa;
    const creatorKeys = validatePublicBundle(vector.creatorKeyBundle);
    expect(fingerprintOf(creatorKeys)).toBe(vector.creatorFingerprint);
    const entryDigests = capsa.keychain.keys.map((entry: Loose) => entryDigest(capsa.packageId, vector.creatorPartyId, entry));
    expect(entryDigests).toEqual(vector.entryDigests);
    expect((capsa.files as Loose[]).map((file) => fileDigest(file))).toEqual(vector.fileDigests);
    const canonical = canonicalString(capsa, {
      capsaId: capsa.packageId,
      creatorPartyId: vector.creatorPartyId,
      creatorFingerprint: vector.creatorFingerprint,
      entryDigests,
    });
    expect(canonical).toBe(vector.canonicalString);
    expect(canonical.split('|')).toEqual(vector.parts);
    expect(computeHash(Buffer.from(canonical, 'utf-8'))).toBe(vector.canonicalStringSha256Hex);
    // The capsa's two signatures are over exactly this string
    expect(verifyCanonicalString(canonical, creatorKeys, checkSignatureSet(capsa.signatures))).toBe(true);
    expect(verifyCanonicalString(`${canonical} `, creatorKeys, checkSignatureSet(capsa.signatures))).toBe(false);
  });

  it('never reads the totalSize member', () => {
    const vector = loadVectors('canonical-string').vectors.find((candidate: Loose) => candidate.capsa.files.length > 0);
    const context = {
      capsaId: vector.capsa.packageId,
      creatorPartyId: vector.creatorPartyId,
      creatorFingerprint: vector.creatorFingerprint,
      entryDigests: vector.entryDigests,
    };
    expect(canonicalString({ ...vector.capsa, totalSize: 1 }, context)).toBe(vector.canonicalString);
  });
});
