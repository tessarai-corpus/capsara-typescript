/**
 * CAPSARA-PQ1 vectors : capsa.json and the SDK side of
 * negative.json. Every capsa is verified and decrypted by the receiver the SDK ships; every
 * negative vector must stop with exactly its expected code; the build vectors run against the
 * real builder.
 * @file tests/vectors/pq1-capsa.test.ts
 */

import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { describe, it, expect, vi } from 'vitest';
import axios, { AxiosError, type AxiosInstance, type AxiosResponse, type InternalAxiosRequestConfig } from 'axios';
import { CapsaraClient } from '../../src/client/capsara-client.js';
import type { BuiltCapsa } from '../../src/builder/capsa-builder.js';
import type { BuilderInternals } from '../../src/internal/builder-internals.js';
import { CapsaraCapsaError } from '../../src/errors/capsa-error.js';
import { calculatePrivateKeyFingerprint, checkPublicKeyBundle, loadPrivateKeyBundle } from '../../src/internal/crypto/key-generator.js';
import { RE, SuiteError, checkKeychain, fileDigest, publicBundleOf, validatePublicBundleText } from '../../src/internal/crypto/suite.js';
import {
  decryptCapsa,
  decryptFileBlob,
  decryptFilename,
  parseCapsaText,
  unwrapEntry,
  type DecryptedCapsa,
} from '../../src/internal/decryptor/capsa-decryptor.js';
import { CapsaService } from '../../src/internal/services/capsa-service.js';
import { readPartyKeyRecords, readPartyKeysBody } from '../../src/internal/services/key-service.js';
import type { PartyKey } from '../../src/types/index.js';
import { toResponse, tomorrow, builderWithInternals } from '../fixtures/capsas.js';
import { TEST_LIMITS, testKeyBundle } from '../fixtures/key-bundles.js';
import { NEGATIVE_VECTOR_COUNT, SDK_NEGATIVE_VECTOR_IDS, VECTOR_COUNTS } from '../fixtures/pq1-sdk-vector-ids.js';
import { fromHex, loadBlob, loadVectors, outcomeOf, type Loose } from '../fixtures/pq1-vectors.js';

/**
 * Joins the parts of a text that holds one raw lone UTF-16 code unit: `before`, the code unit
 * written as hex, then `after`. The strings of this SDK are UTF-16, so the unit is kept as it is.
 */
function joinParts(parts: Loose): string {
  return `${parts.before as string}${String.fromCharCode(parseInt(parts.loneCodeUnitHex as string, 16))}${parts.after as string}`;
}

/**
 * The capsa response text of a vector, in the form the vector gives it, undecoded and unparsed:
 * text, bytes (`capsaTextHex`) or parts joined into one string (`capsaTextParts`). Undefined when
 * the vector gives a capsa object.
 */
function capsaBodyOf(input: Loose): string | Buffer | undefined {
  if (input.capsaText !== undefined) return input.capsaText as string;
  if (input.capsaTextHex !== undefined) return fromHex(input.capsaTextHex as string);
  if (input.capsaTextParts !== undefined) return joinParts(input.capsaTextParts);
  return undefined;
}

/** The private key bundle of a vector for the load operation, in the form the vector gives it. */
function privateBundleInputOf(input: Loose): string | Buffer {
  if (input.privateKeyBundleHex !== undefined) return fromHex(input.privateKeyBundleHex as string);
  if (input.privateKeyBundleParts !== undefined) return joinParts(input.privateKeyBundleParts);
  return input.privateKeyBundle as string;
}

/**
 * The `decrypt-capsa` operation. A vector that gives the response as text or bytes goes through
 * the same fetch path as a capsa fetched from the server (the capsa service reads the body
 * unparsed, so a text that is not JSON is refused there as an unexpected response). A capsa
 * object is verified and decrypted directly. A `decrypt-capsa` input marked `localKeychain: true`
 * is a local capsa that holds its complete keychain and no `keychain.digests`; it goes through
 * the local entry point. Every other input is a capsa from the server, which must carry
 * `keychain.digests`.
 */
async function receive(input: Loose): Promise<DecryptedCapsa> {
  const localKeychain = input.localKeychain === true;
  const body = capsaBodyOf(input);
  if (body !== undefined && !localKeychain) {
    const axiosInstance = { get: () => Promise.resolve({ status: 200, data: body }) } as unknown as AxiosInstance;
    return new CapsaService({ axiosInstance }).getDecryptedCapsa(input.requestedId, input.privateKeyBundle, { partyId: input.partyId });
  }
  const capsa: unknown = body !== undefined ? parseCapsaText(body, input.requestedId) : input.capsa;
  return decryptCapsa(capsa, input.privateKeyBundle, { requestedId: input.requestedId, partyId: input.partyId, localKeychain });
}

/**
 * What the positive controls of `decrypt-capsa` decrypt to: the content of the base capsa each
 * was derived from (gen/build/negative.ts). A control that merely did not throw proves little.
 */
const DELEGATION_BASE = { subject: 'Negative vectors: delegation base', body: 'Sent to a delegated recipient.', structured: undefined, filenames: [] };
const CONTENT_BASE = {
  subject: 'Negative vectors: content base',
  body: 'Two files, structured data and one related package.',
  structured: { claimNumber: 'CLM-2026-0042', amount: 18250.75 },
  filenames: ['report.txt', 'scan.bin'],
};
/** N141-bom: a subject whose plaintext begins with EF BB BF; the bytes are content (U+FEFF), not a mark to drop. */
const BOM_SUBJECT = { subject: '\ufeffA subject that begins with U+FEFF.', body: 'A valid body.', structured: undefined, filenames: [] };

/** The vectors whose refusal comes from the add-file call's file name check, with its message. */
const ADD_FILE_REFUSALS: Record<string, string> = {
  'N110-sdk': 'File name must not be empty or only spaces.',
  // The media type of N124 is bad too, and is never looked at
  'N124-sdk': 'File name must not be empty or only spaces.',
};

/**
 * The positive controls of `build` that state the whole keychain they must produce
 * (`expected.keychain`): no record for the creator, a self-send, and the creator as the
 * recipient's delegate.
 */
const KEYCHAIN_CONTROLS: readonly string[] = [
  'N157-sdk', 'N158-sdk', 'N162-sdk', 'N193-first-sdk', 'N193-second-sdk', 'N193-third-sdk',
  'N200-fifth-sdk', 'N200-first-sdk', 'N200-fourth-sdk', 'N200-second-sdk', 'N200-seventh-sdk', 'N200-sixth-sdk', 'N200-third-sdk',
];

const POSITIVE_CONTROLS: Record<string, { subject: string; body: string | undefined; structured: unknown; filenames: string[] }> = {
  'N141-bom-sdk': BOM_SUBJECT,
  'N41-sdk': DELEGATION_BASE,
  'N64-sdk': DELEGATION_BASE,
  // The same content with the two files in the other order (file 0 is the uncompressed one)
  'N106-number-sdk': { ...CONTENT_BASE, filenames: ['scan.bin', 'report.txt'] },
  'N126-rounded-sdk': CONTENT_BASE,
  'N172-fifth-sdk': { subject: 'Negative vectors: direct base', body: 'A valid body.', structured: { a: 1 }, filenames: [] },
  'N186-sixth-sdk': { subject: 'Negative vectors: direct base', body: 'A valid body.', structured: nestedStructured(63), filenames: [] },
};

/** The structured data of N186-sixth: an object holding 63 arrays nested one in the next, the innermost empty. */
function nestedStructured(arrays: number): Record<string, unknown> {
  let inner: unknown = [];
  for (let level = 1; level < arrays; level++) inner = [inner];
  return { a: inner };
}

/** The `decrypt-file` operation: the capsa is verified and unwrapped first, then the file checks run on the blob. */
async function receiveFile(input: Loose): Promise<Buffer> {
  const capsa = await receive(input);
  const file = capsa.files.find((entry) => entry.fileId === input.fileId);
  if (file === undefined) {
    throw new CapsaraCapsaError('The requested file is not in this capsa.', 'FILE_NOT_FOUND', 0);
  }
  return decryptFileBlob(capsa._masterKey, file, loadBlob(input.blob), {
    capsaId: capsa.id,
    fileId: file.fileId,
    ...(typeof input.maxDecompressedSize === 'number' && { maxDecompressedSize: input.maxDecompressedSize }),
  });
}

/** The `unwrap` operation: decapsulate and unwrap one entry, with no capsa and no signature. */
function unwrap(input: Loose): Buffer {
  const bundle = loadPrivateKeyBundle(input.privateKeyBundle);
  const entry = {
    party: input.partyId,
    fingerprint: input.fingerprint,
    permissions: [],
    salt: 'AAAAAAAAAAAAAAAAAAAAAA',
    iv: input.iv,
    encryptedKey: input.encryptedKey,
    kemCiphertext: input.kemCiphertext,
  };
  const [decoded] = checkKeychain({ keys: [entry] }, true);
  return unwrapEntry(input.capsaId, entry, decoded!, bundle);
}

/** The `verify-bundle` operation: bundle validation, then the stated fingerprint. */
function verifyBundle(input: Loose): string {
  if (input.publicKeyBundleText !== undefined) {
    validatePublicBundleText(input.publicKeyBundleText);
    return '';
  }
  return checkPublicKeyBundle(input.publicKeyBundle, input.fingerprint).fingerprint;
}

/**
 * The party key records of a build input. A vector gives them as `parties` (the vector's own form,
 * with `partyId`; `isDelegate` on a record is what the key service says about that party), or as
 * the key service's answer in its wire form (`partiesBodyHex` as bytes, `partiesBodyText` as text).
 * Either way they go through the SDK's party-keys reader, as an answer from the server does,
 * before the builder sees them; a refusal by the reader is the outcome of the vector.
 */
function partyKeysOf(input: Loose): PartyKey[] {
  if (input.partiesBodyHex !== undefined) return readPartyKeysBody(fromHex(input.partiesBodyHex as string));
  if (input.partiesBodyText !== undefined) return readPartyKeysBody(input.partiesBodyText as string);
  const records = (input.parties as Loose[]).map((party) => ({
    id: party.partyId,
    publicKeyBundle: party.publicKeyBundle,
    ...(Object.hasOwn(party, 'fingerprint') && { fingerprint: party.fingerprint }),
    ...(Object.hasOwn(party, 'isDelegate') && { isDelegate: party.isDelegate }),
  }));
  // `partiesDirect` hands the records to the builder as they are, without the reader (N170)
  return input.partiesDirect === true ? (records as PartyKey[]) : readPartyKeyRecords(records);
}

/** The clock of every build vector: the builder reads the date, and no vector depends on the real one. */
const BUILD_CLOCK = new Date('2026-12-03T12:00:00.000Z');
const DAY_MS = 24 * 60 * 60 * 1000;
/** The limit the harness gives the builder as the server's `maxExpirationDays`. */
const MAX_EXPIRATION_DAYS = 3650;

/**
 * A relative date of a build vector (13.2.1): `-1d`, `+1d`, `maxExpirationDays` or
 * `maxExpirationDays+1d`, counted from the build clock.
 */
function dateOfOffset(offset: string): Date {
  const parsed = /^(maxExpirationDays)?(?:([+-]\d+)d)?$/.exec(offset);
  if (parsed === null || offset === '') throw new Error(`unknown date offset ${offset}`);
  const days = (parsed[1] === undefined ? 0 : MAX_EXPIRATION_DAYS) + (parsed[2] === undefined ? 0 : Number(parsed[2]));
  return new Date(BUILD_CLOCK.getTime() + days * DAY_MS);
}

/** A text given whole or in parts (`before`, one lone code unit, `after`). */
function textOf(input: Loose, whole: string, parts: string): string | undefined {
  if (typeof input[whole] === 'string') return input[whole] as string;
  return input[parts] === undefined ? undefined : joinParts(input[parts]);
}

/** Applies the `{ path, char, length }` fills of a build vector to its input. */
function filled(input: Loose): Loose {
  const copy = structuredClone(input) as Loose;
  for (const fill of (input.fill ?? []) as Loose[]) {
    if (typeof fill.path !== 'string' || typeof fill.char !== 'string' || typeof fill.length !== 'number') {
      throw new Error(`unsupported fill ${JSON.stringify(fill)}`);
    }
    const names = (fill.path as string).split('.');
    const last = names.pop()!;
    let holder = copy;
    for (const name of names) holder = holder[name] ??= {};
    holder[last] = (fill.char as string).repeat(fill.length as number);
  }
  return copy;
}

/**
 * The `build` operation against the real builder. The public builder takes a recipient by party
 * ID, always with the `read` permission, and writes a delegate's actingFor once, from the key
 * service's record, so:
 * - a recipient with other permissions, or with an actingFor of its own (N47), is set through the
 *   builder's internal test hook, as stated;
 * - `ivs` replaces the builder's 12-byte IV allocator, and nothing else.
 */
async function build(vectorInput: Loose): Promise<BuiltCapsa> {
  // The builder reads the clock for the expiry checks: it is fixed for the run of every vector
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(BUILD_CLOCK);
  const directory = mkdtempSync(join(tmpdir(), 'pq1-build-'));
  try {
    return await buildUnderClock(filled(vectorInput), directory);
  } finally {
    vi.useRealTimers();
    rmSync(directory, { recursive: true, force: true });
  }
}

async function buildUnderClock(input: Loose, directory: string): Promise<BuiltCapsa> {
  // `recipients` lists party IDs added with the public calls; `recipient` states one recipient
  const recipients: string[] | undefined = Array.isArray(input.recipients) ? input.recipients : undefined;
  const recipient = input.recipient;
  const partyKeys = partyKeysOf(input);
  const plainRecipient = recipients !== undefined || (!Array.isArray(recipient.actingFor) && recipient.permissions.length === 1 && recipient.permissions[0] === 'read');
  const internals: BuilderInternals = {};
  if (!plainRecipient) {
    internals.recipient = {
      partyId: recipient.partyId,
      permissions: recipient.permissions,
      ...(Array.isArray(recipient.actingFor) && { actingFor: recipient.actingFor as string[] }),
    };
  }
  if (Array.isArray(input.ivs)) {
    const ivs = (input.ivs as string[]).map((iv) => fromHex(iv));
    let drawn = 0;
    internals.allocateIv = () => Buffer.from(ivs[Math.min(drawn++, ivs.length - 1)]!);
  }
  const limits = { ...TEST_LIMITS, maxExpirationDays: MAX_EXPIRATION_DAYS };
  const builder = builderWithInternals(input.creatorPartyId, input.creatorPrivateKeyBundle, limits, internals);
  if (recipients !== undefined) builder.addRecipients(...recipients);
  else if (plainRecipient) builder.addRecipient(recipient.partyId);
  if (input.withoutCreatorAccess === true) builder.withoutCreatorAccess();
  builder.withExpiration(typeof input.expiresAtOffset === 'string' ? dateOfOffset(input.expiresAtOffset) : tomorrow());
  const subject = textOf(input, 'subject', 'subjectParts');
  if (subject !== undefined) builder.withSubject(subject);
  const body = textOf(input, 'body', 'bodyParts');
  if (body !== undefined) builder.withBody(body);
  if (input.structured !== undefined) builder.withStructured(input.structured as Record<string, unknown>);
  if (input.structuredParts !== undefined) builder.withStructured({ note: joinParts(input.structuredParts) });
  if (input.metadata !== undefined) Object.assign(builder.metadata, input.metadata);
  for (const [index, file] of ((input.files ?? []) as Loose[]).entries()) {
    const filename = file.filenameParts === undefined ? (file.filename as string) : joinParts(file.filenameParts);
    const content = fromHex(file.contentHex);
    const fields = {
      filename,
      ...(typeof file.mimetype === 'string' && { mimetype: file.mimetype as string }),
      ...(typeof file.transform === 'string' && { transform: file.transform as string }),
      ...(typeof file.expiresAtOffset === 'string' && { expiresAt: dateOfOffset(file.expiresAtOffset) }),
    };
    if (file.fromPath === true) {
      // A file by path is written under its own name, so the builder looks the media type up from it
      const folder = join(directory, String(index));
      mkdirSync(folder);
      const path = join(folder, filename);
      writeFileSync(path, content);
      builder.addFile({ ...fields, path });
    } else {
      builder.addFile({ ...fields, buffer: content });
    }
  }
  return builder.build(partyKeys);
}

/**
 * The `call` operation (13.2.1): an SDK call with a bad path identifier must refuse before any
 * request is sent. The call is made on the real client, logged in and holding a private key, over
 * a transport that records every request after the login. The capsa is not cached, and every
 * route the client could reach answers 404, so a request that was sent would show in the record.
 */
async function call(input: Loose): Promise<undefined> {
  const originalAdapter = axios.defaults.adapter;
  const requests: string[] = [];
  let loggedIn = false;
  axios.defaults.adapter = (config: InternalAxiosRequestConfig): Promise<AxiosResponse> => {
    const url = config.url ?? '';
    const answer = (status: number, body: unknown): Promise<AxiosResponse> => {
      const data = config.responseType === 'arraybuffer' ? Buffer.from(JSON.stringify(body)) : body;
      const response: AxiosResponse = { data, status, statusText: String(status), headers: {}, config };
      return status >= 400
        ? Promise.reject(new AxiosError(`Request failed with status code ${status}`, String(status), config, {}, response))
        : Promise.resolve(response);
    };
    if (url === '/api/auth/login') {
      return answer(200, { party: { id: 'party_caller' }, accessToken: 'access-1', refreshToken: 'refresh-1', expiresIn: 900 });
    }
    if (loggedIn) requests.push(`${(config.method ?? 'get').toUpperCase()} ${url}`);
    return answer(404, { error: { code: 'NOT_FOUND', message: `Unexpected ${url}` } });
  };
  try {
    const client = new CapsaraClient('https://api.example.com', { retry: { maxRetries: 0 } });
    await client.login({ partyId: 'party_caller', password: 'pw' });
    client.setPrivateKey(testKeyBundle(1).privateKeyBundle);
    loggedIn = true;
    switch (input.call as string) {
      case 'getCapsa':
        await client.getCapsa(input.capsaId);
        break;
      case 'deleteCapsa':
        await client.deleteCapsa(input.capsaId);
        break;
      case 'getAudit':
        await client.getAuditEntries(input.capsaId);
        break;
      case 'downloadFile':
        await client.downloadFile(input.capsaId, input.fileId);
        break;
      default:
        throw new Error(`unknown call ${String(input.call)}`);
    }
  } finally {
    axios.defaults.adapter = originalAdapter;
    expect(requests, 'requests sent').toEqual([]);
  }
  return undefined;
}

const OPERATIONS: Record<string, (input: Loose) => unknown> = {
  'decrypt-capsa': receive,
  'decrypt-file': receiveFile,
  unwrap,
  'verify-bundle': verifyBundle,
  // The loader takes the text of the bundle; bytes (N151) are handed over undecoded, as given
  'load-private-bundle': (input: Loose) => loadPrivateKeyBundle(privateBundleInputOf(input)),
  build,
  call,
};

describe('pq1 vectors: capsa.json', () => {
  const vectors = loadVectors('capsa').vectors;

  it('has exactly the vectors of the frozen revision', () => {
    expect(vectors.length).toBe(VECTOR_COUNTS['capsa']);
  });

  describe.each(vectors.map((vector: Loose) => [vector.id as string, vector] as [string, Loose]))('%s', (_id, vector) => {
    const responses = (vector.responses as Loose[]).map((response) => [response.partyId as string, response] as [string, Loose]);

    it.each(responses)('verifies and decrypts for %s', async (partyId, response) => {
      const party = (vector.parties as Loose[]).find((candidate) => candidate.partyId === partyId);
      const capsa = decryptCapsa(response.capsa, party.privateKeyBundle, { requestedId: vector.requestedId, partyId });

      expect(capsa.id).toBe(vector.requestedId);
      expect(capsa.creatorKeyFingerprint).toBe(vector.expected.creatorKeyFingerprint);
      expect(capsa.subject ?? null).toBe(vector.expected.subject);
      expect(capsa.body ?? null).toBe(vector.expected.body);
      expect(capsa.structured ?? null).toEqual(vector.expected.structured);
      const perParty = (vector.expected.perParty as Loose[]).find((candidate) => candidate.partyId === partyId);
      expect(capsa._masterKey.toString('hex')).toBe(perParty.masterKeyHex);
      // The signed total is the sum of the file sizes
      expect(capsa.stats.totalSize).toBe(capsa.files.reduce((sum, file) => sum + file.size, 0));

      expect(capsa.files.length).toBe(vector.expected.files.length);
      for (const [index, file] of capsa.files.entries()) {
        const expected = vector.expected.files[index];
        expect(decryptFilename(file.encryptedFilename, capsa._masterKey, file.filenameIV, file.filenameAuthTag)).toBe(expected.filename);
        const blob = loadBlob(`${vector.id}/${file.fileId}`);
        const content = await decryptFileBlob(capsa._masterKey, file, blob, { capsaId: capsa.id, fileId: file.fileId });
        expect(content.toString('hex')).toBe(expected.contentHex);
      }
    });

    it('is refused when another capsa ID was requested', async () => {
      const response = vector.responses[0];
      const party = (vector.parties as Loose[]).find((candidate) => candidate.partyId === response.partyId);
      const outcome = await outcomeOf(() =>
        decryptCapsa(response.capsa, party.privateKeyBundle, { requestedId: 'capsa_AAAAAAAAAAAAAAAAAAAAAA', partyId: response.partyId })
      );
      expect(outcome.code).toBe('SIGNATURE_VERIFICATION_FAILED');
    });
  });
});

describe('pq1 vectors: negative.json (SDK side)', () => {
  const all = loadVectors('negative').vectors as Loose[];
  const sdk = all.filter((vector) => (vector.appliesTo as string[]).includes('sdk'));

  it('carries no errata: the files state the results directly', () => {
    // An empty file name is refused when the file is added (VALIDATION_ERROR), and no vector
    // names the withdrawn reason EMPTY_FILENAME
    expect(all.some((vector) => vector.expectedReason === 'EMPTY_FILENAME')).toBe(false);
    for (const id of ['N110-sdk', 'N124-sdk']) {
      expect(all.find((vector) => vector.id === id)?.expectedCode, id).toBe('VALIDATION_ERROR');
    }
    expect(all.some((vector) => vector.pending !== undefined)).toBe(false);
    // The local entry point is used exactly where the vectors say
    expect(sdk.filter((vector) => vector.input.localKeychain === true).map((vector) => vector.id as string).sort()).toEqual(['N122-sdk', 'N144-sdk', 'N63-sdk']);
  });

  it('runs exactly the SDK vectors of the frozen revision, each with a known operation', () => {
    expect(all.length).toBe(NEGATIVE_VECTOR_COUNT);
    expect(sdk.length).toBe(SDK_NEGATIVE_VECTOR_IDS.length);
    expect(sdk.map((vector) => vector.id as string)).toEqual(SDK_NEGATIVE_VECTOR_IDS);
    for (const id of [...Object.keys(POSITIVE_CONTROLS), ...Object.keys(ADD_FILE_REFUSALS), ...KEYCHAIN_CONTROLS]) {
      expect(SDK_NEGATIVE_VECTOR_IDS, id).toContain(id);
    }
    // Every build that states a keychain is a positive control, and every such control states one
    const keychainControls = sdk.filter((vector) => vector.operation === 'build' && vector.expected?.keychain !== undefined);
    expect(keychainControls.map((vector) => vector.id as string)).toEqual([...KEYCHAIN_CONTROLS]);
    for (const vector of keychainControls) {
      expect(vector.expectedCode, vector.id).toBeNull();
    }
    // Every decrypt-capsa positive control has its expected content pinned
    const controls = sdk.filter((vector) => vector.operation === 'decrypt-capsa' && vector.expectedCode === null);
    expect(controls.map((vector) => vector.id as string).sort()).toEqual(Object.keys(POSITIVE_CONTROLS).sort());
    for (const vector of sdk) {
      expect(Object.keys(OPERATIONS), vector.id).toContain(vector.operation);
      expect(vector.pending, vector.id).toBeUndefined();
    }
  });

  it.each(sdk.map((vector) => [vector.id as string, vector.expectedCode ?? 'valid', vector] as [string, string, Loose]))(
    '%s: %s',
    async (_id, _code, vector) => {
      const outcome = await outcomeOf(() => OPERATIONS[vector.operation as string]!(vector.input));
      expect(outcome.code).toBe(vector.expectedCode);
      expect(outcome.reason).toBe(vector.expectedReason ?? null);
      for (const [name, value] of Object.entries((vector.expectedDetails ?? {}) as Record<string, unknown>)) {
        expect(outcome.details?.[name], `details.${name}`).toBe(value);
      }
      const addFileMessage = ADD_FILE_REFUSALS[vector.id as string];
      if (addFileMessage !== undefined) {
        expect(outcome.message).toBe(addFileMessage);
      }
      if (vector.expected?.subject !== undefined) {
        expect((outcome.value as DecryptedCapsa).subject).toBe(vector.expected.subject);
      }
      const control = POSITIVE_CONTROLS[vector.id as string];
      if (control !== undefined) {
        // A positive control decrypts to the content of the capsa it was derived from
        const opened = outcome.value as DecryptedCapsa;
        expect(opened.subject).toBe(control.subject);
        expect(opened.body).toBe(control.body);
        expect(opened.structured).toEqual(control.structured);
        expect(
          opened.files.map((file) => decryptFilename(file.encryptedFilename, opened._masterKey, file.filenameIV, file.filenameAuthTag))
        ).toEqual(control.filenames);
        expect(opened._masterKey.length).toBe(32);
      }
      if (vector.operation !== 'build' || vector.expectedCode !== null) {
        return;
      }

      // A build that succeeds: the stated members, and a capsa its own creator can verify and open
      const built = outcome.value as BuiltCapsa;
      const capsa = built.capsa as unknown as Record<string, unknown>;
      for (const member of (vector.expected?.present ?? []) as string[]) {
        expect(capsa[member], member).toEqual(expect.any(String));
      }
      for (const member of (vector.expected?.absent ?? []) as string[]) {
        expect(Object.hasOwn(capsa, member), member).toBe(false);
      }
      for (const [index, expected] of ((vector.expected?.files ?? []) as Loose[]).entries()) {
        expect(built.capsa.files[index]!.mimetype).toBe(expected.mimetype);
        expect(RE.hex64.test(fileDigest(built.capsa.files[index]))).toBe(true);
      }
      const input = vector.input;
      // The creator's registered bundle: its record where the vector has one, else the bundle its
      // own private bundle derives (a build with no record for the creator)
      const creatorRecord = ((input.parties ?? []) as Loose[]).find((party) => party.partyId === input.creatorPartyId);
      const localCreator = loadPrivateKeyBundle(input.creatorPrivateKeyBundle);
      const creator = creatorRecord ?? { publicKeyBundle: publicBundleOf(localCreator.publicKeys), fingerprint: localCreator.fingerprint };
      if (vector.expected?.keychain !== undefined) {
        // Every entry the built capsa must have, in order, on the members the vector states
        const entries = built.capsa.keychain.keys;
        const expectedEntries = vector.expected.keychain as Loose[];
        expect(entries.length).toBe(expectedEntries.length);
        for (const [index, expected] of expectedEntries.entries()) {
          const entry = entries[index]!;
          expect(entry.party, `entry ${index} party`).toBe(expected.party);
          expect(entry.fingerprint, `entry ${index} fingerprint`).toBe(expected.fingerprint);
          expect(entry.permissions, `entry ${index} permissions`).toEqual(expected.permissions);
          expect(entry.actingFor ?? null, `entry ${index} actingFor`).toEqual(expected.actingFor);
          expect(entry.encryptedKey !== '' && entry.kemCiphertext !== '', `entry ${index} hasKey`).toBe(expected.hasKey);
        }
      }
      if (vector.expected?.creatorEntryFingerprint !== undefined) {
        // The creator's own entry carries the fingerprint of the creator's local bundle
        const entry = built.capsa.keychain.keys.find((candidate) => candidate.party === input.creatorPartyId);
        expect(entry?.fingerprint).toBe(vector.expected.creatorEntryFingerprint);
        expect(calculatePrivateKeyFingerprint(input.creatorPrivateKeyBundle)).toBe(vector.expected.creatorEntryFingerprint);
      }
      expect(built.recipientKeyFingerprints).toEqual(
        built.capsa.keychain.keys.map((entry) => ({ party: entry.party, fingerprint: entry.fingerprint }))
      );
      if (input.withoutCreatorAccess === true) {
        // No entry for the creator: the sender is not in the keychain of its own capsa
        expect(built.capsa.keychain.keys.some((entry) => entry.party === input.creatorPartyId)).toBe(false);
        const refusal = await outcomeOf(() =>
          decryptCapsa(toResponse(built, input.creatorPartyId, creator.publicKeyBundle, input.creatorPartyId), input.creatorPrivateKeyBundle, {
            requestedId: built.capsa.packageId,
            partyId: input.creatorPartyId,
          })
        );
        expect(refusal.code).toBe('NOT_IN_KEYCHAIN');
        return;
      }
      const opened = decryptCapsa(
        toResponse(built, input.creatorPartyId, creator.publicKeyBundle, input.creatorPartyId),
        input.creatorPrivateKeyBundle,
        { requestedId: built.capsa.packageId, partyId: input.creatorPartyId }
      );
      expect(opened.creatorKeyFingerprint).toBe(creator.fingerprint);
      expect(opened.subject).toBe(input.subject ? input.subject : undefined);
      expect(opened.body).toBe(input.body ? input.body : undefined);
    }
  );

  it('reports a suite failure as a typed SDK error with the capsa ID', async () => {
    const vector = sdk.find((candidate) => candidate.operation === 'decrypt-capsa' && candidate.expectedCode === 'UNSUPPORTED_SUITE');
    expect(vector).toBeDefined();
    let caught: unknown;
    try {
      await receive(vector.input);
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(CapsaraCapsaError);
    expect(caught).not.toBeInstanceOf(SuiteError);
    expect((caught as CapsaraCapsaError).statusCode).toBe(0);
    expect((caught as CapsaraCapsaError).details).toEqual({ capsaId: vector.input.requestedId });
  });
});
