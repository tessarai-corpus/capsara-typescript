/**
 * Verifies and decrypts a received capsa in a fixed order of checks, and a downloaded file
 * likewise. The order is what makes each failure produce exactly one code; nothing is released
 * when a check fails.
 */

import { b64uStrict, b64uStrictAny, zero } from '../crypto/bytes.js';
import { decodeUtf8Strict } from '../crypto/json-text.js';
import * as prim from '../crypto/primitives.js';
import { decompressData } from '../crypto/compression.js';
import { loadPrivateKeyBundle, zeroPrivateKeyBundle, type LoadedPrivateKeyBundle } from '../crypto/key-generator.js';
import { verifyCanonicalString } from '../crypto/signatures.js';
import {
  CanonicalError,
  LEN,
  RE,
  SuiteError,
  TEXT_FIELDS,
  canonicalString,
  capsaFaultCode,
  checkCapsaShape,
  checkSignatureSet,
  decapsulate,
  deriveWrapKey,
  entryDigest,
  fingerprintOfSigning,
  hasDuplicate,
  isPlainObject,
  keyCommitmentMatches,
  parseJsonBody,
  parseJsonText,
  shapeRule,
  unwrapMasterKey,
  validateCreatorSigningKeys,
  wrapBinding,
  type DecodedEntry,
  type RawSigning,
  type SuiteCode,
} from '../crypto/suite.js';
import { CapsaraCapsaError } from '../../errors/capsa-error.js';
import type { Capsa, CapsaSignature, CapsaStatus, KeychainEntry, EncryptedFile, CapsaMetadata } from '../../types/index.js';

/** Default of the receiver's own decompression limit: 1 GiB. */
export const DEFAULT_MAX_DECOMPRESSED_SIZE = 1_073_741_824;

/** A private key bundle: its text, or one already loaded by loadPrivateKeyBundle(). */
export type PrivateKeyInput = string | LoadedPrivateKeyBundle;

export interface DecryptedCapsa {
  id: string;
  creator: string;
  /**
   * Fingerprint of the creator key bundle both signatures were verified against. Compare it with
   * a fingerprint you obtained from the creator to know which key signed this capsa.
   */
  creatorKeyFingerprint: string;
  createdAt: string;
  updatedAt: string;
  status: CapsaStatus | null | undefined;

  version: string;
  suite: string;

  subject?: string;
  body?: string;
  structured?: Record<string, unknown>;

  files: EncryptedFile[];

  /**
   * For a delegate: the recipients the server recorded this open for, as it stated them. Empty
   * when it recorded none (a delegate of several recipients that did not say whom it acted for).
   * Absent for a party that is not a delegate on the capsa.
   */
  onBehalfOf?: string[];

  accessControl: {
    expiresAt?: string;
  };

  _masterKey: Buffer;

  clearMasterKey(): void;

  keychain: {
    keys: KeychainEntry[];
    digests?: string[];
  };

  signatures: CapsaSignature[];

  metadata?: CapsaMetadata;

  stats: {
    /** Sum of the signed file sizes. */
    totalSize: number;
    fileCount: number;
    lastAccessedAt?: string;
  };

  _encrypted: Capsa;
}

export interface DecryptCapsaOptions {
  /**
   * The capsa ID the caller asked for. A capsa whose `id` is anything else is refused:
   * there is no form that accepts whatever ID the object states.
   */
  requestedId: string;
  /** The caller's party ID, used to find its keychain entry. */
  partyId?: string;
  /** Earlier private key bundles, tried after the current one in the order given. */
  previousPrivateKeys?: readonly PrivateKeyInput[];
  /**
   * Set ONLY for a capsa object the caller states is local and holds its complete keychain, such
   * as one just built: its entry digests are then computed from `keychain.keys`. Never set it
   * for a capsa that came from the server. Without it, `keychain.digests` must be present, as it
   * is in every server response; a capsa without it is not what was signed
   * (SIGNATURE_VERIFICATION_FAILED). The rule is the caller's choice, never inferred from what
   * the capsa leaves out.
   */
  localKeychain?: boolean;
}

/** Turns a suite failure into the SDK's capsa error, with the capsa ID in `details`. */
function capsaError(error: SuiteError, capsaId: string, extra?: Record<string, unknown>): CapsaraCapsaError {
  const failure = new CapsaraCapsaError(error.message, error.code, 0, { capsaId, ...error.details, ...extra });
  failure.cause = error;
  return failure;
}

function fail(code: SuiteCode, detail: string): never {
  throw new SuiteError(code, detail);
}

/** A capsa that passed verification: it is what its creator signed for the requested ID. */
interface VerifiedCapsa {
  capsa: Capsa;
  creatorKeys: RawSigning;
  creatorKeyFingerprint: string;
  /** The decoded key material of each returned keychain entry, in array order. */
  entries: DecodedEntry[];
}

/** The verification checks, up to and including the signatures. Throws SuiteError. */
function verify(received: unknown, requestedId: string, localKeychain = false): VerifiedCapsa {
  // The response is the capsa that was asked for
  if (!isPlainObject(received) || typeof requestedId !== 'string' || received['id'] !== requestedId) {
    return fail('SIGNATURE_VERIFICATION_FAILED', 'the capsa is not the one requested');
  }
  // The eight shape and suite checks, with UNSUPPORTED_SUITE where the server answers 426
  const shape = shapeRule(received);
  if (shape === 'malformed') return fail('VALIDATION_ERROR', 'version or suite is not a string');
  if (shape !== null) return fail('UNSUPPORTED_SUITE', shape);
  // A capsa that carries the whole creator bundle is not a version 3 response, with or
  // without creatorSigningKeys beside it; then creatorSigningKeys must be present
  if (Object.hasOwn(received, 'creatorKeyBundle')) return fail('INVALID_PUBLIC_KEY', 'the capsa carries creatorKeyBundle');
  const creatorSigningKeys = received['creatorSigningKeys'];
  // The member is present whatever its value: null or a string is a malformed object, not an
  // absent one, so a server cannot turn "the keys are malformed" into "there are no keys"
  if (!Object.hasOwn(received, 'creatorSigningKeys')) return fail('SIGNATURE_KEY_MISSING', 'no creatorSigningKeys');
  // The creatorSigningKeys object must have the exact shape
  const creatorKeys = validateCreatorSigningKeys(creatorSigningKeys);
  // The creator fingerprint, from the two signing keys and the stated hash of the encryption
  // keys. It is checked against the creator's own entry and it is part 6 of the signed
  // string, so a wrong signing key or a wrong hash fails one of the two.
  const creatorKeyFingerprint = fingerprintOfSigning(creatorKeys);
  // The signature set rules, then the signature encodings
  const signatures = checkSignatureSet(received['signatures']);
  // The shape pass over the capsa and every entry, then the key material pass in array order
  const entries = checkCapsaShape(received, false, 'id');
  const capsa = received as unknown as Capsa;
  const keys = capsa.keychain.keys;
  // The creator's own entry must carry the fingerprint computed from the creator's signing keys
  const creatorEntry = keys.find((entry) => entry.party === capsa.creator);
  if (creatorEntry !== undefined && creatorEntry.fingerprint !== creatorKeyFingerprint) {
    return fail('FINGERPRINT_MISMATCH', 'the creator entry does not carry the fingerprint computed from creatorSigningKeys');
  }
  // keychain.digests holds the digest of every returned entry; the canonical string can be built
  const notSigned = (detail: string): never => fail('SIGNATURE_VERIFICATION_FAILED', detail);
  if (typeof capsa.creator !== 'string') return notSigned('creator');
  let canonical: string;
  try {
    const computed = keys.map((entry) => entryDigest(capsa.id, capsa.creator, entry));
    const listed: unknown = capsa.keychain.digests;
    let digests: string[];
    if (localKeychain) {
      // A local capsa that holds its complete keychain: the digests are those of its entries
      if (listed !== undefined) return notSigned('a local capsa states keychain.digests');
      digests = computed;
    } else {
      // A capsa from the server: missing, not an array and empty are all refused
      const items: unknown[] = Array.isArray(listed) ? (listed as unknown[]) : [];
      if (items.length < 1 || items.length > 100) return notSigned('digests list');
      if (!items.every((digest): digest is string => typeof digest === 'string' && RE.hex64.test(digest))) return notSigned('digest format');
      if (hasDuplicate(items)) return notSigned('a digest is listed twice');
      if (!computed.every((digest) => items.includes(digest))) return notSigned('an entry digest is not in keychain.digests');
      digests = items;
    }
    canonical = canonicalString(capsa, {
      capsaId: capsa.id,
      creatorPartyId: capsa.creator,
      creatorFingerprint: creatorKeyFingerprint,
      entryDigests: digests,
    });
  } catch (error) {
    if (error instanceof CanonicalError) return notSigned(`a signed part cannot be built: ${error.message}`);
    throw error;
  }
  // Both signatures, always both
  if (!verifyCanonicalString(canonical, creatorKeys, signatures)) return notSigned('the signatures do not verify');
  return { capsa, creatorKeys, creatorKeyFingerprint, entries };
}

/** The caller's entry, by party and then by actingFor. */
function findCallerEntry(keys: KeychainEntry[], partyId: string | undefined): number {
  if (partyId) {
    let index = keys.findIndex((entry) => entry.party === partyId);
    if (index < 0) index = keys.findIndex((entry) => entry.actingFor?.includes(partyId));
    if (index < 0) return fail('NOT_IN_KEYCHAIN', 'no entry for the caller');
    return index;
  }
  if (keys.length === 0) return fail('NOT_IN_KEYCHAIN', 'the keychain has no entries');
  if (keys.length !== 1) return fail('PRIVATE_KEY_NOT_AVAILABLE', 'several entries and no caller party ID');
  return 0;
}

function decryptField(masterKey: Buffer, data: unknown, iv: unknown, tag: unknown): Buffer {
  const dataBytes = b64uStrictAny(data, 1);
  const ivBytes = b64uStrict(iv, LEN.iv);
  const tagBytes = b64uStrict(tag, LEN.tag);
  const plain = dataBytes === null || ivBytes === null || tagBytes === null ? null : prim.aesGcmDecrypt(masterKey, ivBytes, null, dataBytes, tagBytes);
  if (plain === null) return fail('CONTENT_DECRYPTION_FAILED', 'a field does not open under the master key');
  return plain;
}

/** Decrypted text is UTF-8; bytes that are not are refused, never replaced with U+FFFD. */
function strictText(plain: Buffer): string {
  const text = decodeUtf8Strict(plain);
  if (text === null) return fail('CONTENT_DECRYPTION_FAILED', 'decrypted text is not valid UTF-8');
  return text;
}

interface DecryptedContent {
  subject?: string;
  body?: string;
  structured?: Record<string, unknown>;
}

/**
 * Every text field that is present and every file's encrypted filename is decrypted
 * before anything is returned, so one bad tag yields nothing.
 */
function decryptContent(capsa: Capsa, masterKey: Buffer): DecryptedContent {
  const fields = capsa as unknown as Record<string, unknown>;
  const text: Partial<Record<'structured' | 'subject' | 'body', string>> = {};
  for (const [field, data, iv, tag] of TEXT_FIELDS) {
    // A missing member and the empty string are both absent
    if (fields[data] !== undefined && fields[data] !== '') {
      text[field] = strictText(decryptField(masterKey, fields[data], fields[iv], fields[tag]));
    }
  }
  for (const file of capsa.files ?? []) {
    strictText(decryptField(masterKey, file.encryptedFilename, file.filenameIV, file.filenameAuthTag));
  }
  let structured: Record<string, unknown> | undefined;
  if (text.structured !== undefined) {
    // Structured data is exactly one JSON object under the strict JSON rules in full: one value
    // and nothing after it, nesting of at most 64, numbers in the binary64 range, no duplicate
    // member name and no unpaired surrogate escape. Any failure is a malformed capsa, in every
    // SDK alike.
    let parsed: unknown;
    try {
      parsed = parseJsonText(text.structured, () => 'CONTENT_DECRYPTION_FAILED');
    } catch {
      return fail('CONTENT_DECRYPTION_FAILED', 'structured data is not JSON');
    }
    if (!isPlainObject(parsed)) return fail('CONTENT_DECRYPTION_FAILED', 'structured data is not a JSON object');
    structured = parsed;
  }
  return { subject: text.subject, body: text.body, structured };
}

/**
 * For one keychain entry with a key: decapsulate, derive the wrap key and
 * unwrap the master key. The binding is built from the entry's own party and fingerprint.
 * @throws SuiteError INVALID_KEM_CIPHERTEXT, KEY_DECRYPTION_FAILED
 */
export function unwrapEntry(
  capsaId: string,
  entry: { party: string; fingerprint: string },
  decoded: DecodedEntry,
  bundle: LoadedPrivateKeyBundle
): Buffer {
  if (decoded.encryptedKey === null || decoded.kemCiphertext === null) return fail('NO_ENCRYPTED_KEY', 'the entry has no key');
  // ct_T is validated before any secret is used
  const sharedSecret = decapsulate(bundle.keys.mlKemSeed, bundle.keys.ecdhScalar, bundle.publicKeys.ecdh, decoded.kemCiphertext);
  // The wrap binding, the wrap key, then the unwrap
  const binding = wrapBinding(capsaId, entry.party, entry.fingerprint);
  const wrapKey = deriveWrapKey(sharedSecret, binding);
  const masterKey = unwrapMasterKey(wrapKey, decoded.iv, binding, decoded.encryptedKey);
  zero(sharedSecret, wrapKey);
  if (masterKey === null) return fail('KEY_DECRYPTION_FAILED', 'the wrapped key does not open');
  return masterKey;
}

/** The key and content steps on a verified capsa. Returns the master key and the decrypted content. */
function open(
  verified: VerifiedCapsa,
  privateKey: PrivateKeyInput,
  options: DecryptCapsaOptions
): { masterKey: Buffer; content: DecryptedContent } {
  const { capsa, entries } = verified;
  // Every private bundle supplied with the capsa is valid; one already loaded was checked then.
  // A bundle loaded here from its text is this call's own copy and is zeroed before returning.
  const loadedHere: LoadedPrivateKeyBundle[] = [];
  try {
    const bundles = [privateKey, ...(options.previousPrivateKeys ?? [])].map((bundle) => {
      if (typeof bundle !== 'string') return bundle;
      const loaded = loadPrivateKeyBundle(bundle);
      loadedHere.push(loaded);
      return loaded;
    });
    // The caller's own entry
    const index = findCallerEntry(capsa.keychain.keys, options.partyId);
    const entry = capsa.keychain.keys[index]!;
    const decoded = entries[index]!;
    // The entry must carry a key
    if (decoded.encryptedKey === null || decoded.kemCiphertext === null) return fail('NO_ENCRYPTED_KEY', 'the entry has no key');
    // The current bundle, then earlier ones in the order they were added
    const bundle = bundles.find((candidate) => candidate.fingerprint === entry.fingerprint);
    if (bundle === undefined) {
      // The entry's fingerprint tells the caller which earlier key bundle to add
      throw new SuiteError('PRIVATE_KEY_NOT_AVAILABLE', 'no configured bundle has the entry fingerprint', undefined, {
        fingerprint: entry.fingerprint,
      });
    }
    // Decapsulate, derive the wrap key and unwrap the master key
    const masterKey = unwrapEntry(capsa.id, entry, decoded, bundle);
    try {
      // The recomputed key commitment must equal the stated one
      if (!keyCommitmentMatches(masterKey, capsa.id, capsa.keyCommitment)) {
        return fail('KEY_DECRYPTION_FAILED', 'the master key is not the committed one');
      }
      // Decrypt all text fields and filenames
      return { masterKey, content: decryptContent(capsa, masterKey) };
    } catch (error) {
      // Nothing is released on failure, the master key included
      zero(masterKey);
      throw error;
    }
  } finally {
    for (const bundle of loadedHere) zeroPrivateKeyBundle(bundle);
  }
}

function capsaIdOf(received: unknown, requestedId: string): string {
  return typeof requestedId === 'string' ? requestedId : isPlainObject(received) && typeof received['id'] === 'string' ? received['id'] : '';
}

/**
 * Verify, then decrypt, a capsa in response shape. `options.requestedId` is
 * the ID the caller asked for. Signature verification is never skipped.
 * @throws CapsaraCapsaError with the code of the first step that fails
 */
export function decryptCapsa(received: unknown, privateKey: PrivateKeyInput, options: DecryptCapsaOptions): DecryptedCapsa {
  let verified: VerifiedCapsa;
  let opened: { masterKey: Buffer; content: DecryptedContent };
  try {
    verified = verify(received, options.requestedId, options.localKeychain === true);
    opened = open(verified, privateKey, options);
  } catch (error) {
    if (error instanceof SuiteError) throw capsaError(error, capsaIdOf(received, options.requestedId));
    throw error;
  }
  const { capsa, creatorKeyFingerprint } = verified;
  const { masterKey, content } = opened;
  const files = capsa.files ?? [];

  const decryptedCapsa: DecryptedCapsa = {
    id: capsa.id,
    creator: capsa.creator,
    creatorKeyFingerprint,
    createdAt: capsa.createdAt,
    updatedAt: capsa.updatedAt,
    status: capsa.status,
    version: capsa.version,
    suite: capsa.suite,
    subject: content.subject,
    body: content.body,
    structured: content.structured,
    files,
    accessControl: capsa.accessControl,
    keychain: capsa.keychain,
    signatures: capsa.signatures,
    metadata: capsa.metadata,
    stats: {
      // The signed total: the sum of the file sizes. The capsa's totalSize member is not signed
      // and is never read.
      totalSize: files.reduce((sum, file) => sum + file.size, 0),
      fileCount: files.length,
    },
    _encrypted: capsa,
    _masterKey: masterKey, // Redefined below as non-enumerable
    clearMasterKey: function () {},
  };

  Object.defineProperty(decryptedCapsa, '_masterKey', {
    value: masterKey,
    enumerable: false,
    writable: false,
    configurable: true, // Allow clearMasterKey() to replace it with an empty buffer
  });

  decryptedCapsa.clearMasterKey = function () {
    if (this._masterKey && this._masterKey.length > 0) {
      this._masterKey.fill(0);

      Object.defineProperty(this, '_masterKey', {
        value: Buffer.alloc(0),
        enumerable: false,
        writable: false,
        configurable: false, // Lock down after clearing
      });
    }
  };

  return decryptedCapsa;
}

/**
 * Parses a capsa response from its bytes or text: valid UTF-8, no
 * duplicate member name and no unpaired surrogate, each refused with the code of the object that
 * holds it. A body that is not bytes or text, or is not JSON, throws another Error.
 * @throws CapsaraCapsaError for a JSON text fault
 */
export function parseCapsaText(body: unknown, capsaId: string): unknown {
  try {
    return parseJsonBody(body, capsaFaultCode);
  } catch (error) {
    if (error instanceof SuiteError) throw capsaError(error, capsaId);
    throw error;
  }
}

/**
 * Verifies a capsa without decrypting it and returns the fingerprint of the
 * creator key bundle the signatures were verified against.
 * @throws CapsaraCapsaError with the code of the first step that fails
 */
export function verifyCreatorSignature(received: unknown, requestedId: string, localKeychain = false): string {
  try {
    return verify(received, requestedId, localKeychain).creatorKeyFingerprint;
  } catch (error) {
    if (error instanceof SuiteError) throw capsaError(error, capsaIdOf(received, requestedId));
    throw error;
  }
}

/** The members of a verified file entry that a download needs (taken from the verified capsa). */
export interface VerifiedFileMetadata {
  /** The signed size of the encrypted blob in bytes. */
  size: number;
  hash: string;
  iv: string;
  authTag: string;
  compressed?: boolean;
  originalSize?: number;
  encryptedFilename: string;
  filenameIV: string;
  filenameAuthTag: string;
}

/**
 * The file checks and decryption on the complete downloaded bytes of one file. The whole
 * blob is hashed and matched against the signed hash before a byte is decrypted; a compressed
 * file is decompressed to exactly its signed `originalSize`, which must not be above
 * `maxDecompressedSize`.
 * @throws CapsaraCapsaError FILE_HASH_MISMATCH or DOWNLOAD_FAILED
 */
export async function decryptFileBlob(
  masterKey: Buffer,
  file: VerifiedFileMetadata,
  blob: Buffer,
  context: { capsaId: string; fileId: string; maxDecompressedSize?: number }
): Promise<Buffer> {
  const { capsaId, fileId } = context;
  const failure = (code: 'FILE_HASH_MISMATCH' | 'DOWNLOAD_FAILED', detail: string): CapsaraCapsaError =>
    capsaError(new SuiteError(code, detail), capsaId, { fileId });
  // A blob of another length cannot be the signed one, so it is refused before it is hashed
  if (blob.length !== file.size) throw failure('FILE_HASH_MISMATCH', 'the blob does not have the signed size');
  if (prim.computeHash(blob) !== file.hash) throw failure('FILE_HASH_MISMATCH', 'the blob is not the signed one');
  // Decrypt under the master key
  const iv = b64uStrict(file.iv, LEN.iv);
  const tag = b64uStrict(file.authTag, LEN.tag);
  const plain = iv === null || tag === null ? null : prim.aesGcmDecrypt(masterKey, iv, null, blob, tag);
  if (plain === null) throw failure('DOWNLOAD_FAILED', 'the file does not open under the master key');
  if (file.compressed !== true) return plain;
  const originalSize = file.originalSize;
  if (typeof originalSize !== 'number' || !Number.isSafeInteger(originalSize) || originalSize < 1) {
    throw failure('DOWNLOAD_FAILED', 'a compressed file has no signed originalSize');
  }
  // The receiver's own maximum is checked against the signed size before anything is decompressed
  if (originalSize > (context.maxDecompressedSize ?? DEFAULT_MAX_DECOMPRESSED_SIZE)) {
    throw failure('DOWNLOAD_FAILED', 'the signed originalSize is above maxDecompressedSize');
  }
  let content: Buffer;
  try {
    // The library stops as soon as the output would pass the signed size
    content = await decompressData(plain, originalSize);
  } catch {
    throw failure('DOWNLOAD_FAILED', 'decompression failed or passed the signed originalSize');
  }
  if (content.length !== originalSize) throw failure('DOWNLOAD_FAILED', 'the decompressed output is shorter than the signed originalSize');
  return content;
}

/**
 * Decrypts a file name with the master key.
 * @throws Error if the name does not open
 */
export function decryptFilename(encryptedFilename: string, masterKey: Buffer, iv: string, authTag: string): string {
  const data = b64uStrictAny(encryptedFilename, 1);
  const ivBytes = b64uStrict(iv, LEN.iv);
  const tagBytes = b64uStrict(authTag, LEN.tag);
  const plain = data === null || ivBytes === null || tagBytes === null ? null : prim.aesGcmDecrypt(masterKey, ivBytes, null, data, tagBytes);
  if (plain === null) {
    throw new Error('Failed to decrypt filename: authentication failed or corrupted ciphertext');
  }
  const name = decodeUtf8Strict(plain);
  if (name === null) {
    throw new Error('Failed to decrypt filename: the name is not valid UTF-8');
  }
  return name;
}
