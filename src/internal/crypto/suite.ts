/**
 * CAPSARA-PQ1 composition.
 * Primitives come from primitives.ts (node:crypto). This file only concatenates, length-prefixes,
 * validates encodings and calls primitives in the order the format requires.
 */

import { b64u, b64uStrict, b64uStrictAny, concat, equalBytes, hex, list, lp16, u16, u64, u8, unhex, utf8, zero } from './bytes.js';
import { JsonTooDeepError, decodeUtf8Strict, firstMemberFault, hasUnpairedSurrogate, type JsonPath } from './json-text.js';
import * as prim from './primitives.js';
import type { CreatorSigningKeys, KeychainEntry, PublicKeyBundle } from '../types.js';

// ---- constants ------------------------------------------------------------------------------

export const SUITE = 'CAPSARA-PQ1';
export const CAPSA_VERSION = '3.0.0';
export const ALG_ML_DSA = 'ML-DSA-87';
export const ALG_ECDSA = 'ECDSA-P384-SHA384';
export const PRIVATE_BUNDLE_TYPE = 'capsara-private-key-bundle';

const KEM_LABEL = utf8('MLKEM1024-P384');
const WRAP_SALT = utf8('CAPSARA-PQ1-WRAP');
const KEY_COMMIT_LABEL = utf8('CAPSARA-PQ1-KEY-COMMIT');
const KEY_COMMIT_SALT = utf8('CAPSARA-PQ1-COMMIT');

export const LEN = {
  mlKemPublic: 1568,
  mlKemCiphertext: 1568,
  mlKemSeed: 64,
  mlDsaPublic: 2592,
  mlDsaSignature: 4627,
  mlDsaSeed: 32,
  p384Public: 97,
  p384Scalar: 48,
  ecdsaSignature: 96,
  kemCiphertext: 1665,
  masterKey: 32,
  encryptedKey: 48,
  iv: 12,
  tag: 16,
  salt: 16,
  fingerprint: 32,
} as const;

/** The P-384 group order n. */
const P384_N = unhex('ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973');

/** The P-384 field prime p. */
const P384_P = unhex('fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff');

/** Every pattern matches the whole value: no multi-line flag, so `$` is the very end. */
export const RE = {
  capsaId: /^capsa_[A-Za-z0-9_-]{22}$/,
  partyId: /^[A-Za-z0-9_-]{1,100}$/,
  hex64: /^[a-f0-9]{64}$/,
  permission: /^[a-z_]{1,32}$/,
  fileId: /^file_[A-Za-z0-9_-]+\.enc$/,
  mimetype: /^[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,126}\/[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,126}$/,
  transform: /^[\x21-\x7e]{1,2048}$/,
  /** A version with at most five digits per number and no leading zero. */
  version: /^(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})(?:[-+][0-9A-Za-z.+-]{1,64})?$/,
} as const;

/** A string that matches a pattern from start to end. */
function matches(pattern: RegExp, value: unknown): value is string {
  return typeof value === 'string' && pattern.test(value);
}

// ---- errors --------------------------------------------------------------------

export type SuiteCode =
  | 'UNSUPPORTED_SUITE'
  | 'INVALID_PUBLIC_KEY'
  | 'FINGERPRINT_MISMATCH'
  | 'INVALID_PRIVATE_KEY'
  | 'INVALID_SIGNATURE_SET'
  | 'INVALID_SIGNATURE_ENCODING'
  | 'SIGNATURE_VERIFICATION_FAILED'
  | 'SIGNATURE_KEY_MISSING'
  | 'INVALID_KEM_CIPHERTEXT'
  | 'INVALID_ENCRYPTED_KEY'
  | 'INVALID_KEYCHAIN'
  | 'KEY_DECRYPTION_FAILED'
  | 'VALIDATION_ERROR'
  | 'NO_ENCRYPTED_KEY'
  | 'NOT_IN_KEYCHAIN'
  | 'PRIVATE_KEY_NOT_AVAILABLE'
  | 'CONTENT_DECRYPTION_FAILED'
  | 'FILE_HASH_MISMATCH'
  | 'FILE_NOT_FOUND'
  | 'DOWNLOAD_FAILED';

/** The one message a caller sees for each code, the same in every SDK. */
export const SUITE_MESSAGES: Record<SuiteCode, string> = {
  UNSUPPORTED_SUITE:
    'This capsa uses a version or cryptographic suite that is not supported here. If you are using a Capsara SDK, upgrade to the latest version.',
  INVALID_PUBLIC_KEY: 'Invalid public key bundle: not a valid CAPSARA-PQ1 key bundle.',
  FINGERPRINT_MISMATCH: 'Public key fingerprint does not match the public key.',
  INVALID_PRIVATE_KEY: 'Invalid private key bundle: not a valid CAPSARA-PQ1 private key bundle.',
  INVALID_SIGNATURE_SET: 'Signatures are invalid: exactly one ML-DSA-87 and one ECDSA-P384-SHA384 signature are required.',
  INVALID_SIGNATURE_ENCODING: 'Signature encoding is invalid.',
  SIGNATURE_VERIFICATION_FAILED: 'Signature verification failed.',
  SIGNATURE_KEY_MISSING: 'Capsa has no creator signing keys; its signatures cannot be verified.',
  INVALID_KEM_CIPHERTEXT: 'Invalid KEM ciphertext: not a valid CAPSARA-PQ1 ciphertext.',
  INVALID_ENCRYPTED_KEY: 'Invalid encrypted key: not a valid CAPSARA-PQ1 wrapped key.',
  INVALID_KEYCHAIN: 'Invalid keychain entry: encryptedKey and kemCiphertext must both be present or both be empty.',
  KEY_DECRYPTION_FAILED: 'Master key decryption failed.',
  VALIDATION_ERROR: 'Invalid capsa.',
  NO_ENCRYPTED_KEY: 'This party has no encrypted key in the keychain. It may be a delegated recipient without direct access.',
  NOT_IN_KEYCHAIN: 'This party is not in the capsa keychain. Cannot decrypt.',
  PRIVATE_KEY_NOT_AVAILABLE:
    'None of the configured private key bundles matches the key this capsa was encrypted to. ' +
    'If this account rotated its key, add the earlier private key bundle with addPreviousPrivateKey().',
  CONTENT_DECRYPTION_FAILED: 'Failed to decrypt the content of this capsa.',
  FILE_HASH_MISMATCH: 'File content does not match its signed hash.',
  FILE_NOT_FOUND: 'The requested file is not in this capsa.',
  DOWNLOAD_FAILED: 'The file could not be downloaded, decrypted or decompressed.',
};

export const VALIDATION_MESSAGES = {
  salt: 'Invalid keychain entry: salt must be 16 bytes.',
  duplicateValue: 'Invalid keychain entry: permissions and actingFor must not contain duplicate values.',
  keyCommitment: 'Invalid capsa: keyCommitment must be 64 lowercase hex characters.',
  partyTwice: 'Invalid keychain: a party appears more than once.',
  duplicateMember: 'Invalid JSON: duplicate member name.',
  notWellFormed: 'Invalid JSON: text is not well-formed Unicode.',
  size: 'Invalid capsa: file sizes must be integers from 1 to 9007199254740991 and their total must not exceed 9007199254740991.',
} as const;

/**
 * A failure of a CAPSARA-PQ1 rule. `message` is the caller-facing text;
 * `detail` says what was wrong, for logs and tests, and is never shown to a caller.
 */
export class SuiteError extends Error {
  readonly code: SuiteCode;
  readonly detail: string;
  /** Members the caller-facing error carries in its `details`, beside the capsa ID. */
  readonly details: Readonly<Record<string, unknown>> | undefined;

  constructor(
    code: SuiteCode,
    detail = '',
    message: string = SUITE_MESSAGES[code],
    details?: Readonly<Record<string, unknown>>
  ) {
    super(message);
    this.name = 'SuiteError';
    this.code = code;
    this.detail = detail;
    this.details = details;
  }
}

/**
 * Text whose encoding is not valid: bytes that are not valid UTF-8, or a string that is not
 * well-formed Unicode. The fault belongs to no object, so the code is the one for the whole
 * text. A reader of a response that is not a capsa reports it as an unexpected response.
 */
export class TextEncodingError extends SuiteError {
  constructor(code: SuiteCode, detail: string) {
    super(code, detail, code === 'VALIDATION_ERROR' ? VALIDATION_MESSAGES.notWellFormed : undefined);
  }
}

function shapeError(detail: string, message: string = `Invalid capsa: ${detail}.`): SuiteError {
  return new SuiteError('VALIDATION_ERROR', detail, message);
}

// ---- decoded key material -------------------------------------------------------------------

/** The four raw public keys of a bundle, decoded. */
export interface RawPublic {
  mlKem: Buffer;
  ecdh: Buffer;
  mlDsa: Buffer;
  ecdsa: Buffer;
}

/** The four raw private values of a bundle, decoded. */
export interface RawPrivate {
  mlKemSeed: Buffer;
  ecdhScalar: Buffer;
  mlDsaSeed: Buffer;
  ecdsaScalar: Buffer;
}

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function hasExactlyMembers(value: Record<string, unknown>, names: readonly string[]): boolean {
  return Object.keys(value).length === names.length && names.every((name) => Object.hasOwn(value, name));
}

// ---- P-384 checks done by this code, not the library ---------------------

/** Scalar range: 48 bytes, not zero, less than n (byte-by-byte comparison). Node checks neither. */
export function isValidP384Scalar(scalar: Uint8Array): boolean {
  if (scalar.length !== LEN.p384Scalar) return false;
  if (scalar.every((byte) => byte === 0)) return false;
  return Buffer.compare(Buffer.from(scalar), P384_N) < 0;
}

/**
 * A P-384 public point: first this code's own check (97 bytes, first byte 0x04, both coordinates
 * less than p), then the library's point decoder. Node alone accepts a compressed point and the
 * one-byte point at infinity.
 */
export function isValidP384Public(point: Uint8Array): boolean {
  if (point.length !== LEN.p384Public || point[0] !== 0x04) return false;
  const x = Buffer.from(point.subarray(1, 49));
  const y = Buffer.from(point.subarray(49, 97));
  if (Buffer.compare(x, P384_P) >= 0 || Buffer.compare(y, P384_P) >= 0) return false;
  try {
    prim.p384PublicImport(point);
    return true;
  } catch {
    return false;
  }
}

// ---- JSON text ----------------------------------------------------------------

/**
 * Parses JSON text, in three steps. The string must be well-formed Unicode, or it is refused
 * with the code for the whole text. It must then be one complete, well-formed JSON value nested
 * no deeper than the limit: if it is not, a SyntaxError is thrown and nothing else is looked at.
 * Last, a duplicate member name or an escaped unpaired surrogate is refused with the code of the
 * object that holds it.
 */
export function parseJsonText(text: string, codeFor: (path: JsonPath) => SuiteCode): unknown {
  // First the encoding: a string must be well-formed Unicode, as bytes must be valid UTF-8. A
  // raw lone surrogate could otherwise be joined by the parser with an escaped one written next
  // to it, and text that was never valid would pass. The fault belongs to no object, so the
  // code is the one for the whole text.
  if (hasUnpairedSurrogate(text)) {
    throw new TextEncodingError(codeFor([]), 'the text is not well-formed Unicode');
  }
  // Then: the whole text is exactly one well-formed JSON value. Text that is not is not JSON
  // text, whatever faults come before its syntax error: the parser's SyntaxError goes to the
  // caller, which refuses it the way it refuses anything that is not JSON in that place.
  let parsed: unknown;
  try {
    parsed = JSON.parse(text) as unknown;
  } catch (error) {
    // A parser that runs out of stack has met text far deeper than the nesting limit
    if (error instanceof RangeError) throw new JsonTooDeepError();
    throw error;
  }
  // Then the member checks, in text order. The scan also applies the nesting limit, which makes
  // the text "not JSON" in the same way a syntax error does.
  const fault = firstMemberFault(text);
  if (fault !== null) {
    const code = codeFor(fault.path);
    const where = `/${fault.path.join('/')}`;
    if (fault.kind === 'duplicate') {
      throw new SuiteError(code, `duplicate member name in ${where}`, code === 'VALIDATION_ERROR' ? VALIDATION_MESSAGES.duplicateMember : undefined);
    }
    throw new SuiteError(code, `unpaired surrogate escape in ${where}`, code === 'VALIDATION_ERROR' ? VALIDATION_MESSAGES.notWellFormed : undefined);
  }
  return parsed;
}

/**
 * Request options that make axios hand a response body over as bytes, unparsed, so the SDK's
 * own parser sees the text (`JSON.parse` silently keeps one of two duplicate members).
 */
export const UNPARSED_BODY: { responseType: 'arraybuffer'; transformResponse: Array<(body: unknown) => unknown> } = {
  responseType: 'arraybuffer',
  transformResponse: [(body: unknown): unknown => body],
};

/**
 * Parses a response body that was read unparsed (bytes or text): valid UTF-8,
 * no duplicate member name, no unpaired surrogate. An encoding that is not valid is a
 * TextEncodingError; a member fault is a SuiteError with the code of the object that holds it;
 * a body that is not bytes or text, or is not JSON, throws another Error.
 */
export function parseJsonBody(body: unknown, codeFor: (path: JsonPath) => SuiteCode): unknown {
  let text: string | null;
  if (typeof body === 'string') {
    text = body;
  } else if (body instanceof Uint8Array) {
    text = decodeUtf8Strict(body);
  } else if (body instanceof ArrayBuffer) {
    text = decodeUtf8Strict(new Uint8Array(body));
  } else {
    throw new TypeError('the response body was not read as bytes or text');
  }
  if (text === null) {
    throw new TextEncodingError(codeFor([]), 'the response is not valid UTF-8');
  }
  return parseJsonText(text, codeFor);
}

/**
 * The code of a fault inside a capsa read as text: the nearest named object that contains it
 * decides. An element of `signatures` and the `creatorSigningKeys` object have their own codes;
 * anywhere else in the capsa it is a validation error.
 */
export function capsaFaultCode(path: JsonPath): SuiteCode {
  if (path.length >= 2 && path[0] === 'signatures' && typeof path[1] === 'number') return 'INVALID_SIGNATURE_SET';
  if (path.length >= 1 && path[0] === 'creatorSigningKeys') return 'INVALID_PUBLIC_KEY';
  return 'VALIDATION_ERROR';
}

// ---- public bundle ----------------------------------------------------

const PUBLIC_MEMBERS = ['suite', 'mlKem1024PublicKey', 'ecdhP384PublicKey', 'mlDsa87PublicKey', 'ecdsaP384PublicKey'] as const;
const PRIVATE_MEMBERS = ['type', 'suite', 'mlKem1024Seed', 'ecdhP384PrivateKey', 'mlDsa87Seed', 'ecdsaP384PrivateKey'] as const;

/** Validates a public key bundle. Throws INVALID_PUBLIC_KEY. Returns the decoded keys. */
export function validatePublicBundle(bundle: unknown): RawPublic {
  const fail = (detail: string): never => {
    throw new SuiteError('INVALID_PUBLIC_KEY', detail);
  };
  if (!isPlainObject(bundle)) return fail('not an object');
  if (!hasExactlyMembers(bundle, PUBLIC_MEMBERS)) return fail('members');
  if (bundle['suite'] !== SUITE) return fail('suite');
  const mlKem = b64uStrict(bundle['mlKem1024PublicKey'], LEN.mlKemPublic);
  const ecdh = b64uStrict(bundle['ecdhP384PublicKey'], LEN.p384Public);
  const mlDsa = b64uStrict(bundle['mlDsa87PublicKey'], LEN.mlDsaPublic);
  const ecdsa = b64uStrict(bundle['ecdsaP384PublicKey'], LEN.p384Public);
  if (mlKem === null) return fail('mlKem1024PublicKey encoding or length');
  if (ecdh === null) return fail('ecdhP384PublicKey encoding or length');
  if (mlDsa === null) return fail('mlDsa87PublicKey encoding or length');
  if (ecdsa === null) return fail('ecdsaP384PublicKey encoding or length');
  try {
    prim.mlKemPublicImport(mlKem);
  } catch {
    return fail('mlKem1024PublicKey fails the FIPS 203 encapsulation key check');
  }
  if (!isValidP384Public(ecdh)) return fail('ecdhP384PublicKey is not a valid uncompressed point');
  if (!isValidP384Public(ecdsa)) return fail('ecdsaP384PublicKey is not a valid uncompressed point');
  if (equalBytes(ecdh, ecdsa)) return fail('the ECDH and ECDSA keys are the same point');
  return { mlKem, ecdh, mlDsa, ecdsa };
}

/**
 * The JSON text of a key bundle read from a file or a string: one leading byte
 * order mark is removed, then any run of the four JSON whitespace characters (space, tab, line
 * feed, carriage return) at each end. Nothing else is trimmed: the languages' own trim functions
 * disagree about what whitespace is, so a no-break space or a second byte order mark stays in the
 * text and makes it fail to parse.
 */
export function bundleTextOf(input: string): string {
  const isJsonWhitespace = (code: number): boolean => code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d;
  let start = input.charCodeAt(0) === 0xfeff ? 1 : 0;
  let end = input.length;
  while (start < end && isJsonWhitespace(input.charCodeAt(start))) start++;
  while (end > start && isJsonWhitespace(input.charCodeAt(end - 1))) end--;
  return input.slice(start, end);
}

/** A public bundle given as JSON text: the trimming of key bundle text, the duplicate-name rule, then bundle validation. */
export function validatePublicBundleText(text: string): RawPublic {
  let parsed: unknown;
  try {
    parsed = parseJsonText(bundleTextOf(text), () => 'INVALID_PUBLIC_KEY');
  } catch (error) {
    if (error instanceof SuiteError) throw error;
    throw new SuiteError('INVALID_PUBLIC_KEY', 'not JSON');
  }
  return validatePublicBundle(parsed);
}

export function publicBundleOf(keys: RawPublic): PublicKeyBundle {
  return {
    suite: SUITE,
    mlKem1024PublicKey: b64u(keys.mlKem),
    ecdhP384PublicKey: b64u(keys.ecdh),
    mlDsa87PublicKey: b64u(keys.mlDsa),
    ecdsaP384PublicKey: b64u(keys.ecdsa),
  };
}

const LABEL_BUNDLE_ENC = utf8('CAPSARA-PQ1-BUNDLE-ENC');
const LABEL_BUNDLE_SIG = utf8('CAPSARA-PQ1-BUNDLE-SIG');
const LABEL_BUNDLE = utf8('CAPSARA-PQ1-BUNDLE');

/** The 1693-byte input of the encryption keys hash. */
export function encryptionKeysInput(keys: Pick<RawPublic, 'mlKem' | 'ecdh'>): Buffer {
  return concat(lp16(LABEL_BUNDLE_ENC), lp16(keys.mlKem), lp16(keys.ecdh));
}

/** The 2717-byte input of the signing keys hash. */
export function signingKeysInput(keys: Pick<RawPublic, 'mlDsa' | 'ecdsa'>): Buffer {
  return concat(lp16(LABEL_BUNDLE_SIG), lp16(keys.mlDsa), lp16(keys.ecdsa));
}

/** encHashBytes, the hash of the two encryption keys. */
export function encryptionKeysHashBytes(keys: Pick<RawPublic, 'mlKem' | 'ecdh'>): Buffer {
  return prim.sha256(encryptionKeysInput(keys));
}

/** sigHashBytes, the hash of the two signing keys. */
export function signingKeysHashBytes(keys: Pick<RawPublic, 'mlDsa' | 'ecdsa'>): Buffer {
  return prim.sha256(signingKeysInput(keys));
}

/**
 * The 88-byte outer input. The two inner hashes enter as their raw 32 bytes, each
 * with its two-byte length prefix, never as hex text.
 */
export function fingerprintInputOf(encHash: Uint8Array, sigHash: Uint8Array): Buffer {
  if (encHash.length !== 32 || sigHash.length !== 32) throw new Error('an inner hash must be 32 bytes');
  return concat(lp16(LABEL_BUNDLE), lp16(encHash), lp16(sigHash));
}

/** The outer input of a whole bundle. */
export function fingerprintInput(keys: RawPublic): Buffer {
  return fingerprintInputOf(encryptionKeysHashBytes(keys), signingKeysHashBytes(keys));
}

/** The bundle fingerprint, 64 lowercase hex characters. */
export function fingerprintOf(keys: RawPublic): string {
  return hex(prim.sha256(fingerprintInput(keys)));
}

// ---- creatorSigningKeys -----------------------------------------------------

/** The decoded creatorSigningKeys of a capsa. */
export interface RawSigning {
  mlDsa: Buffer;
  ecdsa: Buffer;
  /** The stated hash of the creator's encryption keys, 32 bytes. */
  encHash: Buffer;
}

const SIGNING_MEMBERS = ['mlDsa87PublicKey', 'ecdsaP384PublicKey', 'encryptionKeysHash'] as const;

/** What the server builds from a creator's registered bundle. */
export function creatorSigningKeysOf(keys: RawPublic): CreatorSigningKeys {
  return {
    mlDsa87PublicKey: b64u(keys.mlDsa),
    ecdsaP384PublicKey: b64u(keys.ecdsa),
    encryptionKeysHash: hex(encryptionKeysHashBytes(keys)),
  };
}

/**
 * The shape of a received creatorSigningKeys: exactly three string members: an ML-DSA-87 key of 2592 bytes, an
 * ECDSA key that is a valid P-384 point, and a hash of 64 lowercase hex characters. Anything
 * else in the object, a `suite` member included, is an extra member.
 * Throws INVALID_PUBLIC_KEY.
 */
export function validateCreatorSigningKeys(value: unknown): RawSigning {
  const fail = (detail: string): never => {
    throw new SuiteError('INVALID_PUBLIC_KEY', detail);
  };
  if (!isPlainObject(value)) return fail('creatorSigningKeys is not an object');
  if (!hasExactlyMembers(value, SIGNING_MEMBERS)) return fail('creatorSigningKeys members');
  for (const member of SIGNING_MEMBERS) {
    if (typeof value[member] !== 'string') return fail(`${member} is not a string`);
  }
  const mlDsa = b64uStrict(value['mlDsa87PublicKey'], LEN.mlDsaPublic);
  const ecdsa = b64uStrict(value['ecdsaP384PublicKey'], LEN.p384Public);
  if (mlDsa === null) return fail('mlDsa87PublicKey encoding or length');
  if (ecdsa === null) return fail('ecdsaP384PublicKey encoding or length');
  if (!isValidP384Public(ecdsa)) return fail('ecdsaP384PublicKey is not a valid uncompressed point');
  const stated = value['encryptionKeysHash'];
  if (!matches(RE.hex64, stated)) return fail('encryptionKeysHash format');
  return { mlDsa, ecdsa, encHash: unhex(stated) };
}

/**
 * The creator fingerprint as a receiver computes it: the signing keys hash from
 * the two keys, the encryption keys hash taken as given. It is the same value as the
 * fingerprint of the whole bundle.
 */
export function fingerprintOfSigning(keys: RawSigning): string {
  return hex(prim.sha256(fingerprintInputOf(keys.encHash, signingKeysHashBytes(keys))));
}

// ---- private bundle -----------------------------------------------------------

/** The four public keys a private bundle's seeds and scalars derive. */
export function derivePublic(keys: RawPrivate): RawPublic {
  if (!isValidP384Scalar(keys.ecdhScalar) || !isValidP384Scalar(keys.ecdsaScalar)) {
    throw new SuiteError('INVALID_PRIVATE_KEY', 'scalar out of range');
  }
  return {
    mlKem: prim.mlKemPublicRaw(prim.mlKemPrivate(keys.mlKemSeed)),
    ecdh: prim.p384PublicRaw(prim.p384Private(keys.ecdhScalar)),
    mlDsa: prim.mlDsaPublicRaw(prim.mlDsaPrivate(keys.mlDsaSeed)),
    ecdsa: prim.p384PublicRaw(prim.p384Private(keys.ecdsaScalar)),
  };
}

/** Private key bundle writer: members in order, two-space indentation, LF, one trailing newline, no BOM. */
export function privateBundleText(keys: RawPrivate, fingerprint: string): string {
  const bundle = {
    type: PRIVATE_BUNDLE_TYPE,
    suite: SUITE,
    fingerprint,
    mlKem1024Seed: b64u(keys.mlKemSeed),
    ecdhP384PrivateKey: b64u(keys.ecdhScalar),
    mlDsa87Seed: b64u(keys.mlDsaSeed),
    ecdsaP384PrivateKey: b64u(keys.ecdsaScalar),
  };
  return `${JSON.stringify(bundle, null, 2)}\n`;
}

export interface ParsedPrivateBundle {
  keys: RawPrivate;
  publicKeys: RawPublic;
  fingerprint: string;
}

/**
 * Private key bundle reader: the private bundle text (one leading BOM and surrounding
 * whitespace accepted). Derives the public keys and the fingerprint, and checks the stated
 * `fingerprint` when the text carries one. Throws INVALID_PRIVATE_KEY.
 */
export function parsePrivateBundle(input: unknown): ParsedPrivateBundle {
  const fail = (detail: string): never => {
    throw new SuiteError('INVALID_PRIVATE_KEY', detail);
  };
  if (typeof input !== 'string') return fail('not text');
  const text = bundleTextOf(input);
  let value: unknown;
  try {
    value = parseJsonText(text, () => 'INVALID_PRIVATE_KEY');
  } catch (error) {
    if (error instanceof SuiteError) throw error;
    return fail('not JSON');
  }
  if (!isPlainObject(value)) return fail('not an object');
  const hasFingerprint = Object.hasOwn(value, 'fingerprint');
  if (!hasExactlyMembers(value, hasFingerprint ? [...PRIVATE_MEMBERS, 'fingerprint'] : PRIVATE_MEMBERS)) return fail('members');
  if (value['type'] !== PRIVATE_BUNDLE_TYPE) return fail('type');
  if (value['suite'] !== SUITE) return fail('suite');
  const mlKemSeed = b64uStrict(value['mlKem1024Seed'], LEN.mlKemSeed);
  const ecdhScalar = b64uStrict(value['ecdhP384PrivateKey'], LEN.p384Scalar);
  const mlDsaSeed = b64uStrict(value['mlDsa87Seed'], LEN.mlDsaSeed);
  const ecdsaScalar = b64uStrict(value['ecdsaP384PrivateKey'], LEN.p384Scalar);
  if (mlKemSeed === null) return fail('mlKem1024Seed encoding or length');
  if (ecdhScalar === null) return fail('ecdhP384PrivateKey encoding or length');
  if (mlDsaSeed === null) return fail('mlDsa87Seed encoding or length');
  if (ecdsaScalar === null) return fail('ecdsaP384PrivateKey encoding or length');
  if (!isValidP384Scalar(ecdhScalar)) return fail('ecdhP384PrivateKey out of range');
  if (!isValidP384Scalar(ecdsaScalar)) return fail('ecdsaP384PrivateKey out of range');
  if (equalBytes(ecdhScalar, ecdsaScalar)) return fail('the two scalars are equal');
  const keys: RawPrivate = { mlKemSeed, ecdhScalar, mlDsaSeed, ecdsaScalar };
  let publicKeys: RawPublic;
  try {
    publicKeys = derivePublic(keys);
  } catch {
    return fail('the public keys cannot be derived');
  }
  const fingerprint = fingerprintOf(publicKeys);
  if (hasFingerprint) {
    const stated = value['fingerprint'];
    if (!matches(RE.hex64, stated)) return fail('fingerprint format');
    if (stated !== fingerprint) return fail('fingerprint is not the one these keys derive');
  }
  return { keys, publicKeys, fingerprint };
}

// ---- hybrid KEM -----------------------------------------------------------------

/** SHA3-256 over ss_PQ || ss_T || ct_T || ek_T || label (288 bytes). */
export function combine(ssPq: Uint8Array, ssT: Uint8Array, ctT: Uint8Array, ekT: Uint8Array): Buffer {
  if (ssPq.length !== 32 || ssT.length !== 48 || ctT.length !== 97 || ekT.length !== 97) {
    throw new Error('combiner: wrong field length');
  }
  return prim.sha3_256(concat(ssPq, ssT, ctT, ekT, KEM_LABEL));
}

/** The ECDH x-coordinate as exactly 48 bytes, left-padded with zeros. */
function padSharedX(x: Buffer): Buffer {
  if (x.length > LEN.p384Scalar) throw new Error('ECDH output longer than 48 bytes');
  return x.length === LEN.p384Scalar ? x : concat(Buffer.alloc(LEN.p384Scalar - x.length), x);
}

/** Encapsulates to a recipient. `recipient` is a validated bundle. One fresh ephemeral key pair per call. */
export function encapsulate(recipient: RawPublic): { kemCiphertext: Buffer; sharedSecret: Buffer } {
  const pq = prim.mlKemEncapsulate(recipient.mlKem);
  const ephemeral = prim.p384Generate();
  const ssT = padSharedX(prim.p384Ecdh(ephemeral.privateKey, recipient.ecdh));
  try {
    return {
      kemCiphertext: concat(pq.ciphertext, ephemeral.publicKey),
      sharedSecret: combine(pq.sharedSecret, ssT, ephemeral.publicKey, recipient.ecdh),
    };
  } finally {
    zero(ephemeral.scalar, pq.sharedSecret, ssT);
  }
}

/** Decapsulates. `ekT` is the receiver's own ecdhP384PublicKey. Throws INVALID_KEM_CIPHERTEXT. */
export function decapsulate(mlKemSeed: Uint8Array, ecdhScalar: Uint8Array, ekT: Uint8Array, kemCiphertext: Uint8Array): Buffer {
  if (kemCiphertext.length !== LEN.kemCiphertext) {
    throw new SuiteError('INVALID_KEM_CIPHERTEXT', 'length');
  }
  const ctPq = Buffer.from(kemCiphertext.subarray(0, LEN.mlKemCiphertext));
  const ctT = Buffer.from(kemCiphertext.subarray(LEN.mlKemCiphertext));
  if (!isValidP384Public(ctT)) {
    throw new SuiteError('INVALID_KEM_CIPHERTEXT', 'ct_T is not a valid P-384 point');
  }
  const ssPq = prim.mlKemDecapsulate(prim.mlKemPrivate(mlKemSeed), ctPq);
  let ssT: Buffer;
  try {
    ssT = padSharedX(prim.p384Ecdh(prim.p384Private(ecdhScalar), ctT));
  } catch {
    zero(ssPq);
    throw new SuiteError('INVALID_KEM_CIPHERTEXT', 'ECDH failed');
  }
  try {
    return combine(ssPq, ssT, ctT, ekT);
  } finally {
    zero(ssPq, ssT);
  }
}

// ---- master key wrap ------------------------------------------------------------

/** The wrap binding. `fingerprint` is the 64-character hex form; its 32 raw bytes are bound. */
export function wrapBinding(capsaId: string, partyId: string, fingerprint: string): Buffer {
  const fingerprintBytes = unhex(fingerprint);
  if (fingerprintBytes.length !== LEN.fingerprint) throw new Error('fingerprint must be 32 bytes');
  return concat(lp16(utf8(SUITE)), lp16(utf8(capsaId)), lp16(utf8(partyId)), lp16(fingerprintBytes));
}

/** HKDF-SHA-256 with the fixed salt and the binding as info. */
export function deriveWrapKey(sharedSecret: Uint8Array, binding: Uint8Array): Buffer {
  return prim.hkdfSha256(sharedSecret, WRAP_SALT, binding, 32);
}

/** AES-256-GCM with the binding as associated data; ciphertext || tag, 48 bytes. */
export function wrapMasterKey(wrapKey: Uint8Array, iv: Uint8Array, binding: Uint8Array, masterKey: Uint8Array): Buffer {
  if (masterKey.length !== LEN.masterKey) throw new Error('master key must be 32 bytes');
  const { ciphertext, tag } = prim.aesGcmEncrypt(wrapKey, iv, binding, masterKey);
  return concat(ciphertext, tag);
}

/** Unwraps the master key. Returns null on a tag failure. */
export function unwrapMasterKey(wrapKey: Uint8Array, iv: Uint8Array, binding: Uint8Array, encryptedKey: Uint8Array): Buffer | null {
  if (encryptedKey.length !== LEN.encryptedKey) return null;
  return prim.aesGcmDecrypt(wrapKey, iv, binding, encryptedKey.subarray(0, 32), encryptedKey.subarray(32));
}

/** HMAC-SHA256 under a key derived from the master key, over the label and capsa ID. */
function keyCommitmentBytes(masterKey: Uint8Array, capsaId: string): Buffer {
  if (masterKey.length !== LEN.masterKey) throw new Error('master key must be 32 bytes');
  const info = concat(lp16(utf8(SUITE)), lp16(utf8(capsaId)));
  const commitKey = prim.hkdfSha256(masterKey, KEY_COMMIT_SALT, info, 32);
  try {
    return prim.hmacSha256(commitKey, concat(KEY_COMMIT_LABEL, lp16(utf8(capsaId))));
  } finally {
    zero(commitKey);
  }
}

/** The key commitment, 64 lowercase hex characters. */
export function keyCommitmentOf(masterKey: Uint8Array, capsaId: string): string {
  return hex(keyCommitmentBytes(masterKey, capsaId));
}

/** The recomputed commitment equals the stated one, compared in constant time. */
export function keyCommitmentMatches(masterKey: Uint8Array, capsaId: string, stated: string): boolean {
  if (!matches(RE.hex64, stated)) return false;
  return prim.constantTimeEqual(keyCommitmentBytes(masterKey, capsaId), unhex(stated));
}

// ---- signature set ------------------------------------------------------------

/**
 * The set rules (INVALID_SIGNATURE_SET), then the encodings
 * (INVALID_SIGNATURE_ENCODING). Returns the two decoded signatures. A 96-byte ECDSA value is
 * always read as raw r || s, never as DER.
 */
export function checkSignatureSet(signatures: unknown): { mlDsa: Buffer; ecdsa: Buffer } {
  const badSet = (detail: string): never => {
    throw new SuiteError('INVALID_SIGNATURE_SET', detail);
  };
  if (!Array.isArray(signatures) || signatures.length !== 2) return badSet('not an array of two');
  const elements = signatures as unknown[];
  const read = (index: number, algorithm: string): string => {
    const element = elements[index];
    if (!isPlainObject(element) || !hasExactlyMembers(element, ['algorithm', 'signature'])) return badSet('element members');
    const signature = element['signature'];
    if (typeof element['algorithm'] !== 'string' || typeof signature !== 'string') return badSet('element types');
    if (element['algorithm'] !== algorithm) return badSet(`element ${index} algorithm`);
    return signature;
  };
  // Both elements are checked as a set before either encoding is looked at
  const mlDsaText = read(0, ALG_ML_DSA);
  const ecdsaText = read(1, ALG_ECDSA);
  const mlDsa = b64uStrict(mlDsaText, LEN.mlDsaSignature);
  const ecdsa = b64uStrict(ecdsaText, LEN.ecdsaSignature);
  if (mlDsa === null || ecdsa === null) {
    throw new SuiteError('INVALID_SIGNATURE_ENCODING', mlDsa === null ? ALG_ML_DSA : ALG_ECDSA);
  }
  return { mlDsa, ecdsa };
}

// ---- capsa shape and keychain entries ---------------------------------------

export interface DecodedEntry {
  iv: Buffer;
  /** null when the entry has no key. */
  encryptedKey: Buffer | null;
  /** null when the entry has no key. */
  kemCiphertext: Buffer | null;
}

export function hasDuplicate(values: readonly unknown[]): boolean {
  return new Set(values).size !== values.length;
}

function isPatternArray(value: unknown, pattern: RegExp, cap: number): value is string[] {
  return Array.isArray(value) && value.length <= cap && value.every((item) => matches(pattern, item));
}

/**
 * The shape pass over the keychain (VALIDATION_ERROR), then the key material pass entry by entry in array order: iv and
 * encryptedKey (INVALID_ENCRYPTED_KEY), kemCiphertext (INVALID_KEM_CIPHERTEXT), both empty or both
 * present (INVALID_KEYCHAIN). No curve point is validated here.
 */
export function checkKeychain(keychain: unknown, requireEntry: boolean): DecodedEntry[] {
  // The shape pass
  if (!isPlainObject(keychain)) throw shapeError('keychain is not an object');
  const keys: unknown = keychain['keys'];
  if (!Array.isArray(keys) || keys.length > 100) throw shapeError('keychain.keys is not an array of at most 100');
  if (requireEntry && keys.length === 0) throw shapeError('keychain.keys is empty');
  const entries: Array<Record<string, unknown>> = [];
  const parties = new Set<string>();
  for (const entry of keys as unknown[]) {
    if (!isPlainObject(entry)) throw shapeError('a keychain entry is not an object');
    const party = entry['party'];
    if (!matches(RE.partyId, party)) throw shapeError('a keychain entry has a malformed party');
    if (!matches(RE.hex64, entry['fingerprint'])) throw shapeError('a keychain entry has a malformed fingerprint');
    const permissions = entry['permissions'];
    const actingFor = entry['actingFor'];
    if (!isPatternArray(permissions, RE.permission, 16)) throw shapeError('a keychain entry has malformed permissions');
    if (actingFor !== undefined && !isPatternArray(actingFor, RE.partyId, 100)) throw shapeError('a keychain entry has a malformed actingFor');
    if (hasDuplicate(permissions) || (actingFor !== undefined && hasDuplicate(actingFor))) {
      throw shapeError('duplicate value in permissions or actingFor', VALIDATION_MESSAGES.duplicateValue);
    }
    if (parties.has(party)) throw shapeError('a party appears twice in the keychain', VALIDATION_MESSAGES.partyTwice);
    parties.add(party);
    if (b64uStrict(entry['salt'], LEN.salt) === null) throw shapeError('salt', VALIDATION_MESSAGES.salt);
    for (const member of ['iv', 'encryptedKey', 'kemCiphertext']) {
      if (typeof entry[member] !== 'string') throw shapeError(`a keychain entry has no ${member} string`);
    }
    entries.push(entry);
  }
  // The key material pass
  return entries.map((entry) => {
    const iv = b64uStrict(entry['iv'], LEN.iv);
    if (iv === null) throw new SuiteError('INVALID_ENCRYPTED_KEY', 'iv');
    let encryptedKey: Buffer | null = null;
    if (entry['encryptedKey'] !== '') {
      encryptedKey = b64uStrict(entry['encryptedKey'], LEN.encryptedKey);
      if (encryptedKey === null) throw new SuiteError('INVALID_ENCRYPTED_KEY', 'encryptedKey');
    }
    let kemCiphertext: Buffer | null = null;
    if (entry['kemCiphertext'] !== '') {
      kemCiphertext = b64uStrict(entry['kemCiphertext'], LEN.kemCiphertext);
      if (kemCiphertext === null) throw new SuiteError('INVALID_KEM_CIPHERTEXT', 'kemCiphertext');
    }
    if ((encryptedKey === null) !== (kemCiphertext === null)) {
      throw new SuiteError('INVALID_KEYCHAIN', 'one of encryptedKey and kemCiphertext is empty');
    }
    return { iv, encryptedKey, kemCiphertext };
  });
}

export type TextField = 'structured' | 'subject' | 'body';

/** The text fields in canonical-string order, with their three capsa members. */
export const TEXT_FIELDS = [
  ['structured', 'encryptedStructured', 'structuredIV', 'structuredAuthTag'],
  ['subject', 'encryptedSubject', 'subjectIV', 'subjectAuthTag'],
  ['body', 'encryptedBody', 'bodyIV', 'bodyAuthTag'],
] as const;

/** An integer from 1 to 2^53 - 1, judged by its binary64 value. */
function isSize(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 1;
}

function checkFileShape(file: unknown): number {
  if (!isPlainObject(file)) throw shapeError('a file entry is not an object');
  const size = file['size'];
  const originalSize = file['originalSize'];
  if (!isSize(size)) throw shapeError('file size', VALIDATION_MESSAGES.size);
  if (originalSize !== undefined && !isSize(originalSize)) throw shapeError('file originalSize', VALIDATION_MESSAGES.size);
  const fileId = file['fileId'];
  const mimetype = file['mimetype'];
  const transform = file['transform'];
  const algorithm = file['compressionAlgorithm'];
  if (!matches(RE.fileId, fileId) || fileId.length > 100) throw shapeError('a file has a malformed fileId');
  if (!matches(RE.mimetype, mimetype) || mimetype.length > 255) throw shapeError('a file has a malformed mimetype');
  if (algorithm !== undefined && algorithm !== 'gzip') throw shapeError('a file has an unknown compressionAlgorithm');
  if (transform !== undefined && !matches(RE.transform, transform)) throw shapeError('a file has a malformed transform');
  // compressed, if present, is a boolean; a compressed file has both compressionAlgorithm and
  // originalSize, and a file that is not compressed has neither
  const compressed = file['compressed'];
  if (compressed !== undefined && typeof compressed !== 'boolean') throw shapeError('a file has a compressed member that is not a boolean');
  if (compressed === true && (algorithm === undefined || originalSize === undefined)) {
    throw shapeError('a compressed file has no compressionAlgorithm or originalSize');
  }
  if (compressed !== true && (algorithm !== undefined || originalSize !== undefined)) {
    throw shapeError('a file that is not compressed has compression members');
  }
  if (b64uStrict(file['iv'], LEN.iv) === null) throw shapeError('a file has a malformed iv');
  if (b64uStrict(file['filenameIV'], LEN.iv) === null) throw shapeError('a file has a malformed filenameIV');
  if (b64uStrict(file['authTag'], LEN.tag) === null) throw shapeError('a file has a malformed authTag');
  if (b64uStrict(file['filenameAuthTag'], LEN.tag) === null) throw shapeError('a file has a malformed filenameAuthTag');
  if (!matches(RE.hex64, file['hash'])) throw shapeError('a file has a malformed hash');
  const encryptedFilename = file['encryptedFilename'];
  if (typeof encryptedFilename !== 'string' || encryptedFilename.length > 2048 || b64uStrictAny(encryptedFilename, 1) === null) {
    throw shapeError('a file has a malformed encryptedFilename');
  }
  return size;
}

/**
 * The shape check for a whole capsa: the shape pass over the capsa's own shape and every
 * keychain entry, then the key material pass over the entries. `idMember` is `id` for a response and
 * `packageId` for an upload body.
 */
export function checkCapsaShape(capsa: unknown, requireEntry: boolean, idMember: 'id' | 'packageId'): DecodedEntry[] {
  if (!isPlainObject(capsa)) throw shapeError('the capsa is not an object');
  if (!matches(RE.hex64, capsa['keyCommitment'])) throw shapeError('keyCommitment', VALIDATION_MESSAGES.keyCommitment);
  if (!matches(RE.capsaId, capsa[idMember])) throw shapeError('the capsa ID is malformed');
  const creator = capsa['creator'];
  if (creator !== undefined && !matches(RE.partyId, creator)) throw shapeError('the creator party ID is malformed');
  const files: unknown = capsa['files'];
  if (files !== undefined) {
    if (!Array.isArray(files) || files.length > 500) throw shapeError('files is not an array of at most 500');
    let total = 0;
    for (const file of files as unknown[]) {
      total += checkFileShape(file);
      // Checked after each addition, while the sum is still exact (two safe integers add exactly)
      if (!Number.isSafeInteger(total)) throw shapeError('total size', VALIDATION_MESSAGES.size);
    }
  }
  // Each encrypted*, *IV and *AuthTag member is a string or is missing; a missing
  // member and the empty string are both "absent". A field whose IV or tag is absent passes here
  // and fails where the canonical string is built.
  for (const [field, data, iv, tag] of TEXT_FIELDS) {
    const cap = field === 'subject' ? 65536 : 1048576;
    for (const member of [data, iv, tag]) {
      if (capsa[member] !== undefined && typeof capsa[member] !== 'string') throw shapeError(`${member} is not a string`);
    }
    const ciphertext = capsa[data] as string | undefined;
    if (ciphertext !== undefined && ciphertext !== '' && (ciphertext.length > cap || b64uStrictAny(ciphertext, 1) === null)) {
      throw shapeError(`${data} is malformed`);
    }
    if (capsa[iv] !== undefined && capsa[iv] !== '' && b64uStrict(capsa[iv], LEN.iv) === null) throw shapeError(`${iv} is malformed`);
    if (capsa[tag] !== undefined && capsa[tag] !== '' && b64uStrict(capsa[tag], LEN.tag) === null) throw shapeError(`${tag} is malformed`);
  }
  const metadata = capsa['metadata'];
  if (isPlainObject(metadata) && metadata['relatedPackages'] !== undefined) {
    if (!isPatternArray(metadata['relatedPackages'], RE.capsaId, 50)) throw shapeError('metadata.relatedPackages is malformed');
  }
  return checkKeychain(capsa['keychain'], requireEntry);
}

// ---- digests ----------------------------------------------------------

/** A part of the canonical string cannot be built or does not match its format. */
export class CanonicalError extends Error {}

function need<T>(value: T | null | undefined, what: string): T {
  if (value === null || value === undefined) throw new CanonicalError(what);
  return value;
}

/** A size for U64: an integer from 0 to 2^53 - 1. */
function sizeOf(value: unknown, what: string): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) throw new CanonicalError(what);
  return value;
}

function optionalString(value: unknown, what: string): string {
  if (value === undefined) return '';
  if (typeof value !== 'string') throw new CanonicalError(what);
  return value;
}

/** The entry digest. The entry's members must already be well-formed (the shape pass). */
export function entryDigest(capsaId: string, creatorPartyId: string, entry: KeychainEntry): string {
  const fingerprint = matches(RE.hex64, entry.fingerprint) ? unhex(entry.fingerprint) : null;
  const salt = need(b64uStrict(entry.salt, LEN.salt), 'entry salt');
  const kemCiphertext = entry.kemCiphertext === '' ? Buffer.alloc(0) : need(b64uStrict(entry.kemCiphertext, LEN.kemCiphertext), 'entry kemCiphertext');
  return hex(
    prim.sha256(
      concat(
        lp16(utf8(SUITE)),
        lp16(utf8(capsaId)),
        lp16(utf8(creatorPartyId)),
        lp16(utf8(entry.party)),
        lp16(need(fingerprint, 'entry fingerprint')),
        lp16(salt),
        lp16(prim.sha256(kemCiphertext)),
        list(entry.permissions),
        list(entry.actingFor ?? [])
      )
    )
  );
}

/** The file digest. Absent and default values encode the same. */
export function fileDigest(file: unknown): string {
  if (!isPlainObject(file)) throw new CanonicalError('file entry is not an object');
  const fileId = file['fileId'];
  const mimetype = file['mimetype'];
  if (typeof fileId !== 'string') throw new CanonicalError('fileId');
  if (typeof mimetype !== 'string') throw new CanonicalError('mimetype');
  const compressed = file['compressed'];
  if (compressed !== undefined && typeof compressed !== 'boolean') throw new CanonicalError('compressed');
  const hash = file['hash'];
  if (!matches(RE.hex64, hash)) throw new CanonicalError('file hash');
  const filename = need(b64uStrictAny(file['encryptedFilename'], 1), 'encryptedFilename');
  const filenameTag = need(b64uStrict(file['filenameAuthTag'], LEN.tag), 'filenameAuthTag');
  return hex(
    prim.sha256(
      concat(
        lp16(utf8(fileId)),
        lp16(unhex(hash)),
        lp16(need(b64uStrict(file['iv'], LEN.iv), 'file iv')),
        lp16(need(b64uStrict(file['filenameIV'], LEN.iv), 'filenameIV')),
        lp16(prim.sha256(concat(filename, filenameTag))),
        lp16(need(b64uStrict(file['authTag'], LEN.tag), 'authTag')),
        u64(sizeOf(file['size'], 'size')),
        lp16(utf8(mimetype)),
        u8(compressed === true ? 1 : 0),
        lp16(utf8(optionalString(file['compressionAlgorithm'], 'compressionAlgorithm'))),
        u64(file['originalSize'] === undefined ? 0 : sizeOf(file['originalSize'], 'originalSize')),
        lp16(utf8(optionalString(file['transform'], 'transform')))
      )
    )
  );
}

/** SHA-256 over the field name, the IV and the hash of ciphertext || tag. */
export function textDigest(field: TextField, iv: unknown, ciphertext: unknown, tag: unknown): string {
  const data = need(b64uStrictAny(ciphertext, 1), `${field} ciphertext`);
  const tagBytes = need(b64uStrict(tag, LEN.tag), `${field} tag`);
  const ivBytes = need(b64uStrict(iv, LEN.iv), `${field} IV`);
  return hex(prim.sha256(concat(lp16(utf8(field)), lp16(ivBytes), lp16(prim.sha256(concat(data, tagBytes))))));
}

/** The related digest, items in array order (not sorted). */
export function relatedDigest(items: readonly unknown[]): string {
  const encoded = items.map((item) => {
    if (typeof item !== 'string') throw new CanonicalError('relatedPackages item');
    return lp16(utf8(item));
  });
  return hex(prim.sha256(concat(u16(items.length), ...encoded)));
}

/**
 * The digest of one text field of a capsa, or null when the field is absent (a
 * missing member and the empty string are both absent). Throws on a half-present field.
 */
function textDigestOf(capsa: Record<string, unknown>, names: (typeof TEXT_FIELDS)[number]): string | null {
  const [field, data, iv, tag] = names;
  const member = (name: string): string | undefined => {
    const value = capsa[name];
    if (value === undefined || value === '') return undefined;
    if (typeof value !== 'string') throw new CanonicalError(`${name} is not a string`);
    return value;
  };
  const ciphertext = member(data);
  if (ciphertext === undefined) {
    if (member(iv) !== undefined || member(tag) !== undefined) throw new CanonicalError(`${field}: an IV or a tag without the field`);
    return null;
  }
  if (member(iv) === undefined || member(tag) === undefined) throw new CanonicalError(`${field}: present without its IV or its tag`);
  return textDigest(field, member(iv), ciphertext, member(tag));
}

// ---- canonical string v3 ------------------------------------------------------

export interface CanonicalContext {
  capsaId: string;
  creatorPartyId: string;
  creatorFingerprint: string;
  /** Entry digests in keychain order, without the `key:` prefix. */
  entryDigests: readonly string[];
}

/**
 * The canonical string of a capsa in upload or response shape. A part that cannot
 * be built throws CanonicalError. Part 3 is the checked sum of every file's size; the capsa's
 * `totalSize` member is never read.
 */
export function canonicalString(capsa: unknown, context: CanonicalContext): string {
  if (!isPlainObject(capsa)) throw new CanonicalError('capsa is not an object');
  const check = (ok: boolean, what: string): void => {
    if (!ok) throw new CanonicalError(what);
  };
  check(matches(RE.capsaId, context.capsaId), 'capsa ID');
  check(matches(RE.partyId, context.creatorPartyId), 'creator party ID');
  check(matches(RE.hex64, context.creatorFingerprint), 'creator fingerprint');
  const commitment = capsa['keyCommitment'];
  if (!matches(RE.hex64, commitment)) throw new CanonicalError('keyCommitment');
  const files: unknown = capsa['files'] ?? [];
  if (!Array.isArray(files)) throw new CanonicalError('files');
  let totalSize = 0;
  const fileParts: string[] = [];
  for (const file of files as unknown[]) {
    fileParts.push(`file:${fileDigest(file)}`);
    totalSize += sizeOf((file as Record<string, unknown>)['size'], 'file size');
    check(Number.isSafeInteger(totalSize), 'total size');
  }
  const parts: string[] = [
    context.capsaId,
    CAPSA_VERSION,
    String(totalSize),
    SUITE,
    context.creatorPartyId,
    context.creatorFingerprint,
    `mk:${commitment}`,
    ...fileParts,
  ];
  for (const names of TEXT_FIELDS) {
    const digest = textDigestOf(capsa, names);
    if (digest !== null) parts.push(`${names[0]}:${digest}`);
  }
  const metadata = capsa['metadata'];
  if (metadata !== undefined) {
    if (!isPlainObject(metadata)) throw new CanonicalError('metadata');
    const related: unknown = metadata['relatedPackages'];
    if (related !== undefined) {
      if (!Array.isArray(related)) throw new CanonicalError('relatedPackages');
      if (related.length > 0) parts.push(`related:${relatedDigest(related as unknown[])}`);
    }
  }
  check(context.entryDigests.length >= 1, 'no keychain entry digests');
  for (const digest of context.entryDigests) {
    check(matches(RE.hex64, digest), 'entry digest');
    parts.push(`key:${digest}`);
  }
  for (const part of parts) check(!part.includes('|'), 'a part contains the separator');
  return parts.join('|');
}

/**
 * Every IV of a capsa: file IVs and filename IVs, the three text IVs and the
 * keychain entry IVs. A builder refuses a capsa in which two are equal.
 */
export function allIvs(capsa: {
  files?: ReadonlyArray<{ iv: string; filenameIV: string }>;
  structuredIV?: string;
  subjectIV?: string;
  bodyIV?: string;
  keychain: { keys: ReadonlyArray<{ iv: string }> };
}): string[] {
  const ivs: Array<string | undefined> = [];
  for (const file of capsa.files ?? []) ivs.push(file.iv, file.filenameIV);
  ivs.push(capsa.structuredIV, capsa.subjectIV, capsa.bodyIV);
  for (const entry of capsa.keychain.keys) ivs.push(entry.iv);
  return ivs.filter((iv): iv is string => typeof iv === 'string' && iv !== '');
}

// ---- old shapes and other suites ---------------------------------------------

/**
 * The eight checks, in order, on a parsed capsa. `old` is what the server answers
 * with 426, `malformed` is VALIDATION_ERROR and `unsupported` is UNSUPPORTED_SUITE; null means
 * the capsa is version 3.0.0 of this suite. A receiver gives UNSUPPORTED_SUITE for `old`.
 */
export function shapeRule(capsa: Record<string, unknown>): 'old' | 'malformed' | 'unsupported' | null {
  if (Object.hasOwn(capsa, 'signature')) return 'old';
  const version = capsa['version'];
  if (version === undefined) return 'old';
  if (typeof version !== 'string') return 'malformed';
  const parsed = RE.version.exec(version);
  if (parsed !== null && Number(parsed[1]) < 3) return 'old';
  if (version !== CAPSA_VERSION) return 'unsupported';
  const suite = capsa['suite'];
  if (suite === undefined) return 'old';
  if (typeof suite !== 'string') return 'malformed';
  if (suite !== SUITE) return 'unsupported';
  return null;
}
