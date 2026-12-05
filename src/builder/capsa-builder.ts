/** Fluent capsa builder for creating encrypted capsas. */

import * as fs from 'fs';
import * as path from 'path';
import { generateId } from '../internal/utils/id-generator.js';
import { lookupMimeType } from '../internal/utils/mimetype-lookup.js';
import { filenameSendProblem } from '../internal/utils/filename-check.js';
import { RFC3339_RULE, parseRfc3339Ms } from '../internal/utils/rfc3339.js';
import { CapsaraError } from '../errors/capsara-error.js';
import { INVALID_PARTY_KEYS_RESPONSE_MESSAGE } from '../internal/services/key-service.js';
import { zero } from '../internal/crypto/bytes.js';
import { JsonTooDeepError, MAX_JSON_DEPTH, firstMemberFault, hasUnpairedSurrogate } from '../internal/crypto/json-text.js';
import {
  generateMasterKey,
  generateIvBytes,
  randomBytes,
  encryptAES,
  encryptAESRaw,
  computeHash,
} from '../internal/crypto/primitives.js';
import { signCanonicalString } from '../internal/crypto/signatures.js';
import {
  checkPublicKeyBundle,
  loadPrivateKeyBundle,
  zeroPrivateKeyBundle,
  type LoadedPrivateKeyBundle,
} from '../internal/crypto/key-generator.js';
import {
  CAPSA_VERSION,
  RE,
  SUITE,
  SuiteError,
  VALIDATION_MESSAGES,
  allIvs,
  canonicalString,
  deriveWrapKey,
  encapsulate,
  entryDigest,
  hasDuplicate,
  keyCommitmentOf,
  wrapBinding,
  wrapMasterKey,
  type RawPublic,
} from '../internal/crypto/suite.js';
import { compressIfBeneficial } from '../internal/crypto/compression.js';
import { takeBuilderInternals } from '../internal/builder-internals.js';
import type {
  FileInput,
  RecipientConfig,
  PartyKey,
  SystemLimits,
} from '../types/index.js';
import type {
  CapsaMetadata,
  CapsaSignature,
  KeychainEntry,
  EncryptedFile,
} from '../internal/types.js';

/** Refusal for structured data that is not a JSON object; the same text in every sender SDK. */
export const STRUCTURED_NOT_OBJECT_MESSAGE =
  'Structured data must be a JSON object (not an array, string, number or null).';

/** The capsa upload body */
export interface CapsaUploadData {
  packageId: string;
  /** Capsa format version: "3.0.0". */
  version: string;
  /** Cryptographic suite: "CAPSARA-PQ1". */
  suite: string;
  /** Commitment to the master key, 64 lowercase hex characters. */
  keyCommitment: string;
  keychain: { keys: KeychainEntry[] };
  /** Exactly two: ML-DSA-87, then ECDSA-P384-SHA384. */
  signatures: CapsaSignature[];
  accessControl: { expiresAt?: string };
  files: EncryptedFile[];
  metadata?: CapsaMetadata;
  encryptedSubject?: string;
  subjectIV?: string;
  subjectAuthTag?: string;
  encryptedBody?: string;
  bodyIV?: string;
  bodyAuthTag?: string;
  encryptedStructured?: string;
  structuredIV?: string;
  structuredAuthTag?: string;
}

/** Built capsa ready for upload */
export interface BuiltCapsa {
  capsa: CapsaUploadData;
  files: Array<{ metadata: EncryptedFile; data: Buffer }>;
  /**
   * One element per keychain entry, in keychain order: the party and the fingerprint computed
   * from the key bundle that entry was built for. Log it to record which keys a capsa went to.
   */
  recipientKeyFingerprints: Array<{ party: string; fingerprint: string }>;
}

/** Server-aligned validation constants. */
export const SERVER_LIMITS = {
  /** Maximum keychain entries (creator + recipient + delegates) */
  MAX_KEYCHAIN_KEYS: 100,
  /** Maximum base64url-encoded encrypted subject length */
  MAX_ENCRYPTED_SUBJECT: 65_536,
  /** Maximum base64url-encoded encrypted body length */
  MAX_ENCRYPTED_BODY: 1_048_576,
  /** Maximum base64url-encoded encrypted structured data length */
  MAX_ENCRYPTED_STRUCTURED: 1_048_576,
  /** Maximum metadata label length */
  MAX_METADATA_LABEL: 512,
  /** Maximum tags per envelope */
  MAX_METADATA_TAGS: 100,
  /** Maximum characters per tag */
  MAX_TAG_LENGTH: 100,
  /** Maximum metadata notes length */
  MAX_METADATA_NOTES: 10_240,
  /** Maximum related packages */
  MAX_RELATED_PACKAGES: 50,
  /** Maximum party ID length */
  MAX_PARTY_ID_LENGTH: 100,
  /** Maximum characters per related package reference */
  MAX_RELATED_PACKAGE_LENGTH: 28,
  /** Maximum MIME type length */
  MAX_MIMETYPE_LENGTH: 255,
  /** Maximum transform reference length */
  MAX_TRANSFORM_LENGTH: 2_048,
  /** Maximum base64url-encoded encrypted filename length */
  MAX_ENCRYPTED_FILENAME: 2_048,
  /** Maximum UTF-8 bytes of one JSON part in the upload request (the serialized capsa) */
  MAX_JSON_FIELD: 1_048_576,
} as const;

/** Error message when a capsa is built without a recipient. */
const NO_RECIPIENT_MESSAGE =
  'Capsa has no recipient. Call addRecipient() with the party this capsa is sent to.';

function validationError(message: string): CapsaraError {
  return new CapsaraError(message, 'VALIDATION_ERROR', 0);
}

/** `VALIDATION_ERROR`, status 0, with the specific cause in `details.reason`. */
function validationReason(reason: string, message: string): CapsaraError {
  return new CapsaraError(message, 'VALIDATION_ERROR', 0, { reason });
}

/** A string that would reach the capsa with an unpaired surrogate is refused, never substituted. */
function unpairedSurrogateError(what: string): CapsaraError {
  return validationError(`${what} is not well-formed Unicode: it holds an unpaired surrogate.`);
}

/**
 * The refusal for structured data that no receiver would accept, or undefined: a member name or
 * string value with an unpaired surrogate, or nesting deeper than 64 arrays and objects open at
 * once. The data is looked at as it will be written, after any `toJSON` of its values: a lone
 * surrogate is written as an escape, which the scan decodes.
 */
function structuredProblem(structured: Record<string, unknown>): CapsaraError | undefined {
  const tooDeep = (): CapsaraError =>
    validationReason('STRUCTURED_TOO_DEEP', `The structured data is nested deeper than ${MAX_JSON_DEPTH} levels.`);
  let text: string;
  try {
    text = JSON.stringify(structured);
  } catch (error) {
    // Text this deep runs the serializer out of stack; any other failure is left to the build
    return error instanceof RangeError ? tooDeep() : undefined;
  }
  try {
    return firstMemberFault(text)?.kind === 'surrogate' ? unpairedSurrogateError('The structured data') : undefined;
  } catch (error) {
    if (error instanceof JsonTooDeepError) return tooDeep();
    throw error;
  }
}

/** Message of the `NO_CONTENT` error, the same text in every SDK and on the server. */
const NO_CONTENT_MESSAGE = 'This capsa has no content: it needs a file, a subject, a body or structured data.';

/** Message of the `INVALID_PERMISSIONS` error, the same text in every SDK and on the server. */
const INVALID_PERMISSIONS_MESSAGE = 'Keychain permissions do not match the role of the entry.';

/**
 * Permissions a recipient's entry may have: `read` with a key, none for a delegated recipient.
 * The creator is never a delegated recipient, so on a self-send only `read` is a valid statement.
 */
function recipientPermissionsAllowed(recipient: RecipientConfig, selfSend: boolean): boolean {
  const allowed = recipient.actingFor !== undefined && recipient.actingFor.length > 0 ? [['delegate']] : selfSend ? [['read']] : [['read'], []];
  const stated = new Set(recipient.permissions);
  return allowed.some((set) => set.length === stated.size && set.every((permission) => stated.has(permission)));
}

/** A recipient's party ID is not empty and fits the server's limit. */
function checkRecipientId(partyId: string): void {
  if (!partyId || partyId.length === 0) {
    throw validationError('Party ID cannot be empty.');
  }
  if (partyId.length > SERVER_LIMITS.MAX_PARTY_ID_LENGTH) {
    throw validationError(
      `Party ID (${partyId.length} chars) exceeds server limit of ${SERVER_LIMITS.MAX_PARTY_ID_LENGTH} chars.`
    );
  }
}

/** The server's rule for a file transform: an http(s) URL or a prefixed reference `@partyId/id`. */
const TRANSFORM_REFERENCE = /^@[a-zA-Z0-9_-]+\/[a-zA-Z0-9_-]+$/;

function isTransformUrl(value: string): boolean {
  try {
    const protocol = new URL(value).protocol;
    return protocol === 'https:' || protocol === 'http:';
  } catch {
    return false;
  }
}

function fileExpirationFormatProblem(filename: string, expiresAt: string | Date): string {
  const text = expiresAt instanceof Date ? expiresAt.toString() : expiresAt;
  return `Expiration for "${filename}" is not a valid date: ${text}. ${RFC3339_RULE}`;
}

/** Why a file input's optional fields would be refused by the server, or undefined. */
function fileFieldProblem(input: FileInput): string | undefined {
  if (input.mimetype !== undefined && input.mimetype.length > SERVER_LIMITS.MAX_MIMETYPE_LENGTH) {
    return `MIME type (${input.mimetype.length} chars) exceeds server limit of ${SERVER_LIMITS.MAX_MIMETYPE_LENGTH} chars.`;
  }
  if (input.transform) {
    if (input.transform.length > SERVER_LIMITS.MAX_TRANSFORM_LENGTH) {
      return `Transform (${input.transform.length} chars) exceeds server limit of ${SERVER_LIMITS.MAX_TRANSFORM_LENGTH} chars.`;
    }
    if (!TRANSFORM_REFERENCE.test(input.transform) && !isTransformUrl(input.transform)) {
      return 'Transform must be a valid URL (http/https) or a prefixed reference (@partyId/id).';
    }
    // A transform is signed, so it is printable ASCII with no space
    if (!RE.transform.test(input.transform)) {
      return 'Transform must contain only printable ASCII characters and no spaces. Percent-encode any other character.';
    }
  }
  return undefined;
}

const DAY_MS = 24 * 60 * 60 * 1000;

const FALLBACK_MAX_EXPIRATION_DAYS = 3650;

/**
 * A media type in the form that is signed: the text before the first ";",
 * without leading and trailing spaces and tabs, with A to Z in lowercase. Returns undefined when
 * the result is not a type/subtype media type.
 */
export function normalizeMimeType(mimetype: string): string | undefined {
  const normalized = (mimetype.split(';')[0] ?? '')
    .replace(/^[ \t]+|[ \t]+$/g, '')
    .replace(/[A-Z]/g, (letter) => letter.toLowerCase());
  return RE.mimetype.test(normalized) && normalized.length <= SERVER_LIMITS.MAX_MIMETYPE_LENGTH ? normalized : undefined;
}

/** The media type for a file name by its extension, or false: a name with no extension has none. */
function lookupMimeTypeOfName(name: string): string | false {
  return path.extname(name) === '' ? false : lookupMimeType(name);
}

/** One keychain entry the builder is about to make. */
interface PlannedEntry {
  /** The party this entry is for. */
  partyId: string;
  /**
   * The key service's record for the party. Absent only for the creator's own entry when the
   * service returned no record for the creator: that entry needs none.
   */
  partyKey?: PartyKey;
  permissions: string[];
  actingFor?: string[];
  /** False for a delegated recipient, whose entry carries no key. */
  hasKey: boolean;
}

function maxExpirationDays(limits: SystemLimits): number {
  const value = limits.maxExpirationDays;
  return typeof value === 'number' && Number.isFinite(value) && value > 0 ? value : FALLBACK_MAX_EXPIRATION_DAYS;
}

/** `FIELD_TOO_LARGE`, status 0: the capsa JSON is over its limit, which no cap on one member can precede. */
function capsaJsonTooLarge(message: string): CapsaraError {
  return new CapsaraError(message, 'FIELD_TOO_LARGE', 0, { reason: 'CAPSA_JSON_TOO_LARGE' });
}

function buildFailed(reason: string, message: string): CapsaraError {
  return new CapsaraError(message, 'BUILD_FAILED', 0, { reason });
}

/**
 * A key bundle the build cannot use: `INVALID_PRIVATE_KEY`, `INVALID_PUBLIC_KEY` or
 * `FINGERPRINT_MISMATCH`, status 0, with the party in `details`. The same codes and messages in
 * every SDK.
 */
function keyError(error: unknown, partyId: string): unknown {
  if (error instanceof SuiteError) {
    return new CapsaraError(error.message, error.code, 0, { partyId });
  }
  return error;
}

/** Size of a file on disk for the build-time checks; a file that cannot be read fails the build. */
function fileSizeForBuild(filePath: string): number {
  try {
    return fs.statSync(filePath).size;
  } catch (error) {
    throw buildFailed('FILE_READ_FAILED', `Cannot read file "${filePath}": ${error instanceof Error ? error.message : String(error)}`);
  }
}

function readFileAt(filePath: string): Buffer {
  try {
    return fs.readFileSync(filePath);
  } catch (error) {
    throw buildFailed('FILE_READ_FAILED', `Cannot read file "${filePath}": ${error instanceof Error ? error.message : String(error)}`);
  }
}

function fileSizeAt(filePath: string): number {
  try {
    return fs.statSync(filePath).size;
  } catch (error) {
    throw validationError(`Cannot read file "${filePath}": ${error instanceof Error ? error.message : String(error)}`);
  }
}

export class CapsaBuilder {
  subject?: string;
  body?: string;
  structured: Record<string, unknown> = {};

  /** Unencrypted metadata */
  readonly metadata: CapsaMetadata = {};

  /** Expiration date (UTC, rounded to minute) */
  get expiresAt(): Date | undefined {
    return this.#expiresAt ? new Date(this.#expiresAt) : undefined;
  }
  set expiresAt(value: Date | string | undefined) {
    if (value === undefined) {
      this.#expiresAt = undefined;
      return;
    }
    // A string must be an RFC 3339 date-time with an explicit UTC offset, the one form the
    // server accepts; `new Date(text)` would also take date-only and local-time forms.
    const ms = typeof value === 'string' ? parseRfc3339Ms(value) : value.getTime();
    if (ms === undefined || Number.isNaN(ms)) {
      throw validationError(`Invalid expiration date: ${String(value)}. ${RFC3339_RULE}`);
    }
    const dateObj = new Date(ms);
    dateObj.setSeconds(0, 0);
    this.#expiresAt = dateObj.toISOString();
  }

  #creatorId: string;
  #recipients: RecipientConfig[] = [];
  #files: Array<{ input: FileInput }> = [];
  #creatorPrivateKey: string | LoadedPrivateKeyBundle;
  #limits: SystemLimits;
  #expiresAt?: string;
  #allocateIv: () => Buffer;
  #withoutCreatorAccess = false;

  /**
   * @param creatorPrivateKey - The creator's private key bundle: its text, or one already loaded
   */
  constructor(creatorId: string, creatorPrivateKey: string | LoadedPrivateKeyBundle, limits: SystemLimits) {
    // Hooks of the SDK's own tests, on offer only inside withBuilderInternals(); none otherwise
    const internals = takeBuilderInternals();
    if (creatorId.length > SERVER_LIMITS.MAX_PARTY_ID_LENGTH) {
      throw validationError(
        `Party ID (${creatorId.length} chars) exceeds server limit of ${SERVER_LIMITS.MAX_PARTY_ID_LENGTH} chars.`
      );
    }
    this.#creatorId = creatorId;
    this.#creatorPrivateKey = creatorPrivateKey;
    this.#limits = limits;
    this.#allocateIv = internals?.allocateIv ?? generateIvBytes;
    if (internals?.recipient) {
      this.#recipients = [{ ...internals.recipient }];
    }
  }

  /**
   * Add a recipient to the capsa. Call it again for each further recipient.
   *
   * A capsa is one matter and may go to several recipients. Each recipient's registered
   * delegates are added automatically at send time, so every party on the matter reaches the
   * capsa with its own key. A recipient added twice counts once.
   *
   * The recipient may be the creator itself (a self-send); when the creator is the only
   * recipient, the creator's own delegates are added, acting for the creator.
   * @param partyId - Party ID
   * @throws CapsaraError (VALIDATION_ERROR) if the party ID is empty or too long
   */
  addRecipient(partyId: string): this {
    checkRecipientId(partyId);
    if (!this.#recipients.some((recipient) => recipient.partyId === partyId)) {
      this.#recipients.push({ partyId, permissions: ['read'] });
    }
    return this;
  }

  /**
   * Add several recipients to the capsa at once, in order. The same as calling addRecipient()
   * for each: a recipient given twice counts once. Nothing is added if any party ID is invalid.
   * @param partyIds - Party IDs
   * @throws CapsaraError (VALIDATION_ERROR) if a party ID is empty or too long
   */
  addRecipients(...partyIds: string[]): this {
    for (const partyId of partyIds) checkRecipientId(partyId);
    for (const partyId of partyIds) this.addRecipient(partyId);
    return this;
  }

  /**
   * Add a file to the capsa
   * @param input - File input (path or buffer with filename)
   * @throws CapsaraError (VALIDATION_ERROR) if the file name contains "/", "\" or
   * control characters, is empty or only spaces, or is "." or ".."; if the file
   * exceeds the size limit; or if the capsa already has the maximum number of files
   */
  addFile(input: FileInput): this {
    const filenameProblem = filenameSendProblem(input.filename);
    if (filenameProblem) {
      throw validationError(filenameProblem);
    }
    if (hasUnpairedSurrogate(input.filename)) {
      throw unpairedSurrogateError('The file name');
    }
    const fieldProblem = fileFieldProblem(input);
    if (fieldProblem) {
      throw validationError(fieldProblem);
    }
    // A date format error is VALIDATION_ERROR at input time, like the capsa's own expiration
    if (input.expiresAt !== undefined) {
      const ms = typeof input.expiresAt === 'string' ? parseRfc3339Ms(input.expiresAt) : input.expiresAt.getTime();
      if (ms === undefined || Number.isNaN(ms)) {
        throw validationError(fileExpirationFormatProblem(input.filename, input.expiresAt));
      }
    }

    if (this.#files.length >= this.#limits.maxFilesPerCapsa) {
      throw validationError(
        `Cannot add file: capsa already has ${this.#files.length} files (max: ${this.#limits.maxFilesPerCapsa})`
      );
    }

    let fileSize: number;
    if (input.buffer) {
      fileSize = input.buffer.length;
    } else if (input.path) {
      fileSize = fileSizeAt(input.path);
    } else {
      throw validationError('File input must have either path or buffer');
    }

    if (fileSize > this.#limits.maxFileSize) {
      throw validationError(
        `File "${input.filename}" exceeds maximum size of ${Math.floor(this.#limits.maxFileSize / 1024 / 1024)}MB (${fileSize} bytes)`
      );
    }

    this.#files.push({ input });
    return this;
  }

  /**
   * Add a file from a file path
   * @param filePath - File path on disk
   * @param filename - Filename override (defaults to basename)
   * @param mimetype - MIME type (auto-detected if not specified)
   */
  addFileFromPath(filePath: string, filename?: string, mimetype?: string): this {
    const resolvedFilename = filename ?? path.basename(filePath);
    return this.addFile({ path: filePath, filename: resolvedFilename, mimetype });
  }

  /**
   * Add a file from a Buffer
   * @param buffer - File content
   * @param filename - Filename
   * @param mimetype - MIME type (auto-detected if not specified)
   */
  addFileFromBuffer(buffer: Buffer, filename: string, mimetype?: string): this {
    return this.addFile({ buffer, filename, mimetype });
  }

  /**
   * Add multiple files from file paths
   * @param paths - File paths on disk
   */
  addFiles(...paths: string[]): this {
    for (const path of paths) {
      this.addFileFromPath(path);
    }
    return this;
  }

  /**
   * Add multiple files from FileInput objects
   * @param files - File inputs
   */
  addFilesFromInputs(...files: FileInput[]): this {
    for (const file of files) {
      this.addFile(file);
    }
    return this;
  }

  /**
   * Add a text file from string content
   * @param filename - Filename
   * @param content - Text content
   */
  addTextFile(filename: string, content: string): this {
    const buffer = Buffer.from(content, 'utf-8');
    return this.addFile({ buffer, filename, mimetype: 'text/plain' });
  }

  /**
   * Add a JSON file from an object
   * @param filename - Filename
   * @param data - Object to serialize as JSON
   */
  addJsonFile(filename: string, data: unknown): this {
    const json = JSON.stringify(data);
    const buffer = Buffer.from(json, 'utf-8');
    return this.addFile({ buffer, filename, mimetype: 'application/json' });
  }

  /**
   * Set a structured data field
   * @param key - Field key
   * @param value - Field value
   */
  withStructured(key: string, value: unknown): this;
  /**
   * Set multiple structured data fields from an object
   * @param data - Object with fields to add
   */
  withStructured(data: Record<string, unknown>): this;
  withStructured(keyOrData: string | Record<string, unknown>, value?: unknown): this {
    if (typeof keyOrData === 'string') {
      const problem = structuredProblem({ ...this.structured, [keyOrData]: value });
      if (problem) throw problem;
      this.structured[keyOrData] = value;
    } else {
      // Structured data is a JSON object on the wire and every receiver refuses anything else;
      // an array, string, number or null here would be spread into index keys or dropped silently
      if (keyOrData === null || typeof keyOrData !== 'object' || Array.isArray(keyOrData)) {
        throw validationError(STRUCTURED_NOT_OBJECT_MESSAGE);
      }
      const problem = structuredProblem({ ...this.structured, ...keyOrData });
      if (problem) throw problem;
      Object.assign(this.structured, keyOrData);
    }
    return this;
  }

  /**
   * Set the subject
   * @param subject - Subject text
   */
  withSubject(subject: string): this {
    if (hasUnpairedSurrogate(subject)) {
      throw unpairedSurrogateError('The subject');
    }
    this.subject = subject;
    return this;
  }

  /**
   * Set the body
   * @param body - Body text
   */
  withBody(body: string): this {
    if (hasUnpairedSurrogate(body)) {
      throw unpairedSurrogateError('The body');
    }
    this.body = body;
    return this;
  }

  /**
   * Leave the creator out of the keychain. The capsa is still signed by the creator, but it has
   * no entry for the creator, so only the recipient and its delegates can open it; the creator
   * itself gets NOT_IN_KEYCHAIN. The key service's record for the creator is not used.
   * Refused at build with VALIDATION_ERROR (reason CREATOR_IS_RECIPIENT) on a self-send.
   */
  withoutCreatorAccess(): this {
    this.#withoutCreatorAccess = true;
    return this;
  }

  /**
   * Set the expiration
   * @param expiresAt - Expiration date/time
   */
  withExpiration(expiresAt: Date | string): this {
    this.expiresAt = expiresAt;
    return this;
  }

  /** Encrypts text or a file name under the master key with an IV from the builder's allocator. */
  #encryptText(masterKey: Buffer, text: string): { encryptedData: string; iv: string; authTag: string } {
    return encryptAES(Buffer.from(text, 'utf-8'), masterKey, this.#allocateIv());
  }

  getRecipientIds(): string[] {
    return this.#recipients.map((r) => r.partyId);
  }

  getFileCount(): number {
    return this.#files.length;
  }

  /**
   * The keychain entries this capsa will have, in the order of `partyKeys`: the creator, each
   * recipient, and each delegate of a recipient. A delegate registered by several recipients has
   * one entry acting for all of them, in the order the recipients were added.
   */
  #planKeychain(partyKeys: PartyKey[], recipients: RecipientConfig[]): PlannedEntry[] {
    const selfSend = recipients.length === 1 && recipients[0]?.partyId === this.#creatorId;
    // Whom a delegate may act for: the recipients other than the creator, or the creator alone
    // when it sends to itself. The creator's own delegates are not added when it is one of
    // several recipients.
    const principalIds = selfSend
      ? [this.#creatorId]
      : recipients.map((recipient) => recipient.partyId).filter((partyId) => partyId !== this.#creatorId);
    const plan: PlannedEntry[] = [];
    for (const partyKey of partyKeys) {
      const isCreator = partyKey.id === this.#creatorId;
      // Without creator access the service's record for the creator is not used for the keychain
      if (isCreator && this.#withoutCreatorAccess) continue;
      const registeredFor = Array.isArray(partyKey.isDelegate) ? partyKey.isDelegate : [];
      // Each recipient that registered this party as its delegate, named once
      const actingFor = principalIds.filter((partyId) => partyId !== partyKey.id && registeredFor.includes(partyId));
      const recipient = recipients.find((item) => item.partyId === partyKey.id);
      if (isCreator) {
        // The creator's own entry, or its delegate entry when it is a delegate of a recipient
        plan.push(actingFor.length > 0
          ? { partyId: partyKey.id, partyKey, permissions: ['delegate'], actingFor, hasKey: true }
          : { partyId: partyKey.id, partyKey, permissions: [], hasKey: true });
      } else if (recipient) {
        // A recipient is written as a recipient, also when it is a delegate of another recipient.
        // A recipient with no permissions is a delegated recipient: its entry has no key.
        plan.push({
          partyId: partyKey.id,
          partyKey,
          permissions: recipient.permissions,
          ...(recipient.actingFor && { actingFor: recipient.actingFor }),
          hasKey: recipient.permissions.length > 0,
        });
      } else if (actingFor.length > 0) {
        plan.push({ partyId: partyKey.id, partyKey, permissions: ['delegate'], actingFor, hasKey: true });
      }
    }
    // Every capsa has an entry for its creator, built from the creator's own keys. With a record
    // for the creator it stands where that record stood; with none it is the first entry. Without
    // creator access there is none.
    if (!this.#withoutCreatorAccess && !plan.some((entry) => entry.partyId === this.#creatorId)) {
      plan.unshift({ partyId: this.#creatorId, permissions: [], hasKey: true });
    }
    return plan;
  }

  /**
   * Build the capsa with encryption and signatures. A build that could be refused for more than
   * one reason is refused for the first in a fixed order of checks.
   * @param partyKeys - Public key bundles for the creator, the recipient and its delegates
   *   (other parties in the list are ignored)
   */
  async build(partyKeys: PartyKey[]): Promise<BuiltCapsa> {
    // Each build has its own master key, overwritten when the build ends, whatever its outcome.
    // The built capsa carries it only wrapped.
    const masterKey = generateMasterKey();
    const cleanup: Array<() => void> = [];
    try {
      return await this.#buildWith(masterKey, partyKeys, cleanup);
    } finally {
      zero(masterKey);
      for (const step of cleanup) step();
    }
  }

  async #buildWith(masterKey: Buffer, partyKeys: PartyKey[], cleanup: Array<() => void>): Promise<BuiltCapsa> {
    const recipients = this.#recipients;
    if (recipients.length === 0) {
      throw buildFailed('NO_RECIPIENT', NO_RECIPIENT_MESSAGE);
    }

    // The text members can also be set by writing the public properties, which no setter sees
    if (this.subject !== undefined && hasUnpairedSurrogate(this.subject)) throw unpairedSurrogateError('The subject');
    if (this.body !== undefined && hasUnpairedSurrogate(this.body)) throw unpairedSurrogateError('The body');
    const structuredFault = structuredProblem(this.structured);
    if (structuredFault) throw structuredFault;

    // A capsa has content: a file, a subject, a body or structured data. An empty text value
    // is omitted, so it does not count.
    const hasContent = this.#files.length > 0 || this.subject || this.body || Object.keys(this.structured).length > 0;
    if (!hasContent) {
      throw new CapsaraError(NO_CONTENT_MESSAGE, 'NO_CONTENT', 0);
    }

    if (!this.#expiresAt) {
      throw buildFailed('EXPIRATION_REQUIRED',
        'Expiration is required. Call withExpiration() with the date this capsa should ' +
        'expire, based on how long the record needs to be retained.'
      );
    }

    const now = Date.now();
    const maxDays = maxExpirationDays(this.#limits);
    const latestExpiry = now + maxDays * DAY_MS;
    const capsaExpiry = new Date(this.#expiresAt).getTime();
    if (capsaExpiry <= now) {
      throw buildFailed('EXPIRATION_IN_PAST',
        `Expiration ${this.#expiresAt} is in the past. Set an expiration after the current time.`
      );
    }
    if (capsaExpiry > latestExpiry) {
      throw buildFailed('EXPIRATION_TOO_FAR',
        `Expiration ${this.#expiresAt} is more than ${maxDays} days in the future. The latest allowed expiration is ${maxDays} days from now.`
      );
    }

    // Every recipient needs a record, in the order they were added. The creator's own entry
    // needs none: a capsa sent to oneself can be built without one.
    for (const recipient of recipients) {
      const recipientKey = partyKeys.find((key) => key.id === recipient.partyId);
      if (!recipientKey?.publicKeyBundle && recipient.partyId !== this.#creatorId) {
        throw new CapsaraError(
          `Recipient ${recipient.partyId} has no registered public key bundle`,
          'RECIPIENT_KEY_NOT_FOUND',
          0,
          { partyId: recipient.partyId }
        );
      }
    }

    // A party appears once in the key service's answer. The reader of that answer refuses a
    // repeat; records handed to the builder directly are held to the same rule, and neither
    // record is ever picked.
    const seenParties = new Set<string>();
    for (const partyKey of partyKeys) {
      if (seenParties.has(partyKey.id)) {
        throw new CapsaraError(INVALID_PARTY_KEYS_RESPONSE_MESSAGE, 'INVALID_RESPONSE', 0, { partyId: partyKey.id });
      }
      seenParties.add(partyKey.id);
    }

    const plan = this.#planKeychain(partyKeys, recipients);
    // Before every row of the build order: a party key record always states a fingerprint. The
    // key service's reader refuses an answer with a record that does not; a record handed to
    // the builder directly is held to the same rule, and the fingerprint the builder computes is
    // never used in its place.
    for (const { partyKey } of plan) {
      if (partyKey === undefined) continue;
      const stated: unknown = partyKey.fingerprint;
      if (typeof stated !== 'string' || stated.length === 0) {
        throw new CapsaraError(INVALID_PARTY_KEYS_RESPONSE_MESSAGE, 'INVALID_RESPONSE', 0, { partyId: partyKey.id });
      }
    }

    // No value twice in an entry's permissions or actingFor, before anything is encrypted. The
    // recipients' stated values are looked at as stated, whichever entries they end up on.
    for (const entry of [...recipients, ...plan]) {
      if (hasDuplicate(entry.permissions) || hasDuplicate(entry.actingFor ?? [])) {
        throw validationError(VALIDATION_MESSAGES.duplicateValue);
      }
    }
    // The permissions stated for each recipient have the content of its role
    const selfSend = recipients.length === 1 && recipients[0]?.partyId === this.#creatorId;
    if (!recipients.every((recipient) => recipientPermissionsAllowed(recipient, selfSend))) {
      throw new CapsaraError(INVALID_PERMISSIONS_MESSAGE, 'INVALID_PERMISSIONS', 0);
    }
    // When the creator is a recipient, its entry is the recipient's
    if (this.#withoutCreatorAccess && recipients.some((recipient) => recipient.partyId === this.#creatorId)) {
      throw validationReason(
        'CREATOR_IS_RECIPIENT',
        'withoutCreatorAccess() cannot be used when the creator is a recipient: the creator\'s entry is the recipient\'s.'
      );
    }
    if (plan.length > SERVER_LIMITS.MAX_KEYCHAIN_KEYS) {
      throw buildFailed('TOO_MANY_KEYCHAIN_ENTRIES',
        `Keychain has ${plan.length} entries (creator, recipients and delegates), exceeding the server limit of ${SERVER_LIMITS.MAX_KEYCHAIN_KEYS}.`
      );
    }

    // Each file in the order given: empty content, then the media type. (A file name
    // that cannot be sent, an empty one included, was refused when the file was added.)
    const mimetypes: string[] = [];
    for (const { input } of this.#files) {
      const size = input.buffer ? input.buffer.length : input.path ? fileSizeForBuild(input.path) : undefined;
      if (size === undefined) {
        throw buildFailed('FILE_SOURCE_MISSING', 'File input must have either path or buffer');
      }
      if (size === 0) {
        throw buildFailed('EMPTY_FILE', `File "${input.filename}" is empty`);
      }
      // An empty media type is unspecified: a path takes it from the extension of its file name
      // (the last path segment), bytes and an unknown extension get application/octet-stream
      const stated = input.mimetype || (input.path && lookupMimeTypeOfName(path.basename(input.path))) || 'application/octet-stream';
      const mimetype = normalizeMimeType(stated);
      if (mimetype === undefined) {
        throw buildFailed('INVALID_MIMETYPE',
          `MIME type of "${input.filename}" is not a valid media type (type/subtype, for example "application/pdf").`
        );
      }
      mimetypes.push(mimetype);
    }

    // The creator's private key bundle, then each party's bundle in keychain order.
    // Every entry, the delegated recipient's included, is labelled with the fingerprint computed
    // from the bundle that was fetched for it, never with one it was told; the stated fingerprint
    // must be the computed one.
    let creatorKeys: LoadedPrivateKeyBundle;
    const checked: Array<{ keys: RawPublic; fingerprint: string }> = [];
    try {
      if (typeof this.#creatorPrivateKey === 'string') {
        creatorKeys = loadPrivateKeyBundle(this.#creatorPrivateKey);
        // This build's own copy of the creator's private values
        const ownCopy = creatorKeys;
        cleanup.push(() => zeroPrivateKeyBundle(ownCopy));
      } else {
        creatorKeys = this.#creatorPrivateKey;
      }
    } catch (error) {
      throw keyError(error, this.#creatorId);
    }
    // The creator's own record is examined first, then each other party's in keychain order.
    const checkRecord = (partyKey: PartyKey): { keys: RawPublic; fingerprint: string } => {
      try {
        const fetched = checkPublicKeyBundle(partyKey.publicKeyBundle, partyKey.fingerprint);
        if (partyKey.id !== this.#creatorId) return fetched;
        // The creator's own entry is built from the keys this creator holds, never from what
        // the server returned for it: a substituted bundle would otherwise receive the master
        // key under the creator's name. A fetched bundle that is not the creator's own is refused.
        if (fetched.fingerprint !== creatorKeys.fingerprint) {
          throw new SuiteError('FINGERPRINT_MISMATCH', 'the bundle fetched for the creator is not the creator\'s own');
        }
        return { keys: creatorKeys.publicKeys, fingerprint: creatorKeys.fingerprint };
      } catch (error) {
        throw keyError(error, partyKey.id);
      }
    };
    const local = { keys: creatorKeys.publicKeys, fingerprint: creatorKeys.fingerprint };
    const checkedByParty = new Map<PlannedEntry, { keys: RawPublic; fingerprint: string }>();
    const isCreator = (planned: PlannedEntry): boolean => planned.partyId === this.#creatorId;
    for (const entry of [...plan.filter(isCreator), ...plan.filter((planned) => !isCreator(planned))]) {
      // With no record for the creator there is nothing to compare: the entry is the local keys
      checkedByParty.set(entry, entry.partyKey === undefined ? local : checkRecord(entry.partyKey));
    }
    for (const entry of plan) checked.push(checkedByParty.get(entry)!);

    const packageId = `capsa_${generateId(22)}`;
    const encryptedFiles: Array<{ metadata: EncryptedFile; data: Buffer }> = [];
    let totalSize = 0;

    for (const [fileIndex, file] of this.#files.entries()) {
      const input = file.input;
      const fileData = input.buffer ?? readFileAt(input.path!);
      if (fileData.length === 0) {
        throw buildFailed('EMPTY_FILE', `File "${input.filename}" is empty`);
      }

      let dataToEncrypt = fileData;
      let compressed = false;
      if (input.compress !== false) {
        const compression = await compressIfBeneficial(fileData);
        dataToEncrypt = compression.data;
        compressed = compression.compressed;
      }

      const content = encryptAESRaw(dataToEncrypt, masterKey, this.#allocateIv());
      const name = this.#encryptText(masterKey, input.filename);

      if (name.encryptedData.length > SERVER_LIMITS.MAX_ENCRYPTED_FILENAME) {
        throw validationReason('FILENAME_TOO_LONG',
          `Encrypted filename for "${input.filename.slice(0, 30)}..." (${name.encryptedData.length} chars) exceeds server limit of ${SERVER_LIMITS.MAX_ENCRYPTED_FILENAME} chars. Use a shorter filename.`
        );
      }

      let normalizedFileExpiresAt: string | undefined;
      if (input.expiresAt !== undefined) {
        const fileMs = typeof input.expiresAt === 'string'
          ? parseRfc3339Ms(input.expiresAt)
          : input.expiresAt.getTime();
        if (fileMs === undefined || Number.isNaN(fileMs)) {
          // addFile has already refused a malformed date; a date format error is VALIDATION_ERROR
          // everywhere (never a build reason), so this cannot be reached with a checked input
          throw validationError(fileExpirationFormatProblem(input.filename, input.expiresAt));
        }
        const dateObj = new Date(fileMs);
        dateObj.setSeconds(0, 0);
        normalizedFileExpiresAt = dateObj.toISOString();

        // INVALID_FILE_EXPIRATION means what it means on the server: a file expiry in the past or
        // later than the capsa's (multipart.ts); the format is never this code
        if (dateObj.getTime() <= now) {
          throw new CapsaraError(
            `Expiration for "${input.filename}" (${normalizedFileExpiresAt}) is in the past. Set an expiration after the current time.`,
            'INVALID_FILE_EXPIRATION',
            0
          );
        }
        if (dateObj.getTime() > latestExpiry) {
          throw new CapsaraError(
            `Expiration for "${input.filename}" (${normalizedFileExpiresAt}) is more than ${maxDays} days in the future. ` +
            `The latest allowed expiration is ${maxDays} days from now.`,
            'INVALID_FILE_EXPIRATION',
            0,
            { reason: 'FILE_EXPIRATION_TOO_FAR' }
          );
        }
        if (dateObj.getTime() > capsaExpiry) {
          throw new CapsaraError(
            `Expiration for "${input.filename}" (${normalizedFileExpiresAt}) is after the capsa ` +
            `expires (${this.#expiresAt}). A file cannot outlive the capsa that carries it.`,
            'INVALID_FILE_EXPIRATION',
            0
          );
        }
      }

      const fileMetadata: EncryptedFile = {
        fileId: `file_${generateId(16)}.enc`,
        encryptedFilename: name.encryptedData,
        filenameIV: name.iv,
        filenameAuthTag: name.authTag,
        iv: content.iv.toString('base64url'),
        authTag: content.authTag.toString('base64url'),
        mimetype: mimetypes[fileIndex]!,
        size: content.encryptedData.length,
        // SHA-256 of the encrypted blob exactly as uploaded: the ciphertext, without the tag
        hash: computeHash(content.encryptedData),
        hashAlgorithm: 'SHA-256',
        ...(compressed && { compressed: true, compressionAlgorithm: 'gzip' as const, originalSize: fileData.length }),
        ...(normalizedFileExpiresAt !== undefined && { expiresAt: normalizedFileExpiresAt }),
        ...(input.transform && { transform: input.transform }),
      };

      encryptedFiles.push({ metadata: fileMetadata, data: content.encryptedData });
      totalSize += content.encryptedData.length;
    }

    if (totalSize > this.#limits.maxTotalSize) {
      throw buildFailed('TOTAL_SIZE_EXCEEDED',
        `Total capsa size ${totalSize} bytes exceeds maximum of ${Math.floor(this.#limits.maxTotalSize / 1024 / 1024)}MB`
      );
    }

    const capsa: CapsaUploadData = {
      packageId,
      version: CAPSA_VERSION,
      suite: SUITE,
      keyCommitment: keyCommitmentOf(masterKey, packageId),
      keychain: { keys: [] },
      signatures: [],
      files: encryptedFiles.map((f) => f.metadata),
      accessControl: {
        expiresAt: this.#expiresAt,
      },
    };

    // An empty text value is omitted: the capsa has none of the field's three members
    if (this.subject) {
      const result = this.#encryptText(masterKey, this.subject);
      if (result.encryptedData.length > SERVER_LIMITS.MAX_ENCRYPTED_SUBJECT) {
        throw validationReason('SUBJECT_TOO_LARGE',
          `Encrypted subject (${result.encryptedData.length} chars) exceeds server limit of ${SERVER_LIMITS.MAX_ENCRYPTED_SUBJECT} chars. Reduce subject length.`
        );
      }
      capsa.encryptedSubject = result.encryptedData;
      capsa.subjectIV = result.iv;
      capsa.subjectAuthTag = result.authTag;
    }

    if (this.body) {
      const result = this.#encryptText(masterKey, this.body);
      // No capsa can carry a body this long: the capsa JSON is over its own limit first
      if (result.encryptedData.length > SERVER_LIMITS.MAX_ENCRYPTED_BODY) {
        throw capsaJsonTooLarge(`Encrypted body (${result.encryptedData.length} chars) is over ${SERVER_LIMITS.MAX_ENCRYPTED_BODY} chars. Reduce body length.`);
      }
      capsa.encryptedBody = result.encryptedData;
      capsa.bodyIV = result.iv;
      capsa.bodyAuthTag = result.authTag;
    }

    if (Object.keys(this.structured).length > 0) {
      const result = this.#encryptText(masterKey, JSON.stringify(this.structured));
      if (result.encryptedData.length > SERVER_LIMITS.MAX_ENCRYPTED_STRUCTURED) {
        throw capsaJsonTooLarge(`Encrypted structured data (${result.encryptedData.length} chars) is over ${SERVER_LIMITS.MAX_ENCRYPTED_STRUCTURED} chars. Reduce structured data size.`);
      }
      capsa.encryptedStructured = result.encryptedData;
      capsa.structuredIV = result.iv;
      capsa.structuredAuthTag = result.authTag;
    }

    const hasMetadata = this.metadata.label || this.metadata.tags?.length || this.metadata.notes || this.metadata.relatedPackages?.length;
    if (hasMetadata) {
      if (this.metadata.label && this.metadata.label.length > SERVER_LIMITS.MAX_METADATA_LABEL) {
        throw validationReason('METADATA_LABEL_TOO_LONG',
          `Metadata label (${this.metadata.label.length} chars) exceeds server limit of ${SERVER_LIMITS.MAX_METADATA_LABEL} chars.`
        );
      }
      if (this.metadata.tags && this.metadata.tags.length > SERVER_LIMITS.MAX_METADATA_TAGS) {
        throw validationReason('TOO_MANY_TAGS',
          `Metadata tags count (${this.metadata.tags.length}) exceeds server limit of ${SERVER_LIMITS.MAX_METADATA_TAGS}.`
        );
      }
      if (this.metadata.tags) {
        for (const tag of this.metadata.tags) {
          if (tag.length > SERVER_LIMITS.MAX_TAG_LENGTH) {
            throw validationReason('TAG_TOO_LONG',
              `Metadata tag "${tag.slice(0, 20)}..." (${tag.length} chars) exceeds server limit of ${SERVER_LIMITS.MAX_TAG_LENGTH} chars.`
            );
          }
        }
      }
      if (this.metadata.notes && this.metadata.notes.length > SERVER_LIMITS.MAX_METADATA_NOTES) {
        throw validationReason('METADATA_NOTES_TOO_LONG',
          `Metadata notes (${this.metadata.notes.length} chars) exceeds server limit of ${SERVER_LIMITS.MAX_METADATA_NOTES} chars.`
        );
      }
      if (this.metadata.relatedPackages && this.metadata.relatedPackages.length > SERVER_LIMITS.MAX_RELATED_PACKAGES) {
        throw validationReason('TOO_MANY_RELATED_PACKAGES',
          `Related packages count (${this.metadata.relatedPackages.length}) exceeds server limit of ${SERVER_LIMITS.MAX_RELATED_PACKAGES}.`
        );
      }
      for (const related of this.metadata.relatedPackages ?? []) {
        if (related.length > SERVER_LIMITS.MAX_RELATED_PACKAGE_LENGTH) {
          throw validationReason('RELATED_PACKAGE_TOO_LONG',
            `Related package reference "${related.substring(0, 20)}..." (${related.length} chars) exceeds server limit of ${SERVER_LIMITS.MAX_RELATED_PACKAGE_LENGTH} chars.`
          );
        }
        // A related package is signed, so it must be a capsa ID
        if (!RE.capsaId.test(related)) {
          throw validationError(`Related package reference "${related.substring(0, 28)}" is not a capsa ID.`);
        }
      }
      capsa.metadata = this.metadata;
    }

    // One keychain entry per planned party. Each entry with a key gets its own encapsulation,
    // with a fresh ephemeral key, and a wrap key bound to this capsa, the party and its bundle.
    for (const [index, entry] of plan.entries()) {
      const { keys, fingerprint } = checked[index]!;
      const iv = this.#allocateIv();
      let encryptedKey = '';
      let kemCiphertext = '';
      if (entry.hasKey) {
        const kem = encapsulate(keys);
        const binding = wrapBinding(packageId, entry.partyId, fingerprint);
        const wrapKey = deriveWrapKey(kem.sharedSecret, binding);
        encryptedKey = wrapMasterKey(wrapKey, iv, binding, masterKey).toString('base64url');
        kemCiphertext = kem.kemCiphertext.toString('base64url');
        zero(kem.sharedSecret, wrapKey);
      }
      capsa.keychain.keys.push({
        party: entry.partyId,
        encryptedKey,
        kemCiphertext,
        iv: iv.toString('base64url'),
        salt: randomBytes(16).toString('base64url'),
        fingerprint,
        permissions: entry.permissions,
        ...(entry.actingFor && { actingFor: entry.actingFor }),
      });
    }

    // Sizes in range, with a checked sum
    let checkedTotal = 0;
    for (const file of capsa.files) {
      const sizes = file.originalSize === undefined ? [file.size] : [file.size, file.originalSize];
      checkedTotal += file.size;
      if (!sizes.every((size) => Number.isSafeInteger(size) && size >= 1) || !Number.isSafeInteger(checkedTotal)) {
        throw validationError(VALIDATION_MESSAGES.size);
      }
    }

    // Every IV in the capsa is distinct, checked over the complete set before signing.
    // The server performs the same check and will reject duplicates.
    const ivs = allIvs(capsa);
    if (hasDuplicate(ivs)) {
      throw buildFailed('DUPLICATE_IV',
        'Duplicate IV detected across capsa fields. This indicates a CSPRNG failure. Do not send this capsa.'
      );
    }

    const signed = canonicalString(capsa, {
      capsaId: packageId,
      creatorPartyId: this.#creatorId,
      creatorFingerprint: creatorKeys.fingerprint,
      entryDigests: capsa.keychain.keys.map((entry) => entryDigest(packageId, this.#creatorId, entry)),
    });
    capsa.signatures = signCanonicalString(signed, creatorKeys.keys);

    const capsaJsonBytes = Buffer.byteLength(JSON.stringify(capsa), 'utf8');
    if (capsaJsonBytes > SERVER_LIMITS.MAX_JSON_FIELD) {
      throw capsaJsonTooLarge(
        `Capsa metadata (${capsaJsonBytes} bytes) exceeds the server limit of ${SERVER_LIMITS.MAX_JSON_FIELD} bytes per JSON field. ` +
        'Reduce the body, structured data or metadata.'
      );
    }

    return {
      capsa,
      files: encryptedFiles,
      recipientKeyFingerprints: capsa.keychain.keys.map((entry) => ({ party: entry.party, fingerprint: entry.fingerprint })),
    };
  }
}
