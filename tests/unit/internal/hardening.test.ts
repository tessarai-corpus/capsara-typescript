/**
 * Tests for the rules that keep a hostile server or a hostile capsa from getting further than
 * the step that refuses it: the creator's own keychain entry, deeply nested JSON, the lifetime of
 * key material, the download size and hash checks, and capsa IDs in URL paths.
 * @file tests/unit/internal/hardening.test.ts
 */

import { describe, it, expect, vi, afterEach } from 'vitest';
import type { AxiosInstance } from 'axios';
import { CapsaBuilder } from '../../../src/builder/capsa-builder.js';
import { withBuilderInternals } from '../../../src/internal/builder-internals.js';
import { CapsaraCapsaError } from '../../../src/errors/capsa-error.js';
import { duplicateMemberPath, hasUnpairedSurrogate, JsonTooDeepError, MAX_JSON_DEPTH } from '../../../src/internal/crypto/json-text.js';
import { loadPrivateKeyBundle, zeroPrivateKeyBundle } from '../../../src/internal/crypto/key-generator.js';
import * as prim from '../../../src/internal/crypto/primitives.js';
import * as suite from '../../../src/internal/crypto/suite.js';
import { SUITE_MESSAGES, SuiteError, parseJsonBody, parseJsonText, type SuiteCode } from '../../../src/internal/crypto/suite.js';
import { decryptCapsa, decryptFileBlob, decryptFilename, parseCapsaText } from '../../../src/internal/decryptor/capsa-decryptor.js';
import { AuditService } from '../../../src/internal/services/audit-service.js';
import { CapsaService } from '../../../src/internal/services/capsa-service.js';
import { DownloadService } from '../../../src/internal/services/download-service.js';
import { INVALID_CAPSA_ID_MESSAGE } from '../../../src/internal/utils/capsa-id.js';
import { buildTestCapsa, tomorrow, TEST_CREATOR_ID, TEST_RECIPIENT_ID, builderWithInternals } from '../../fixtures/capsas.js';
import { TEST_LIMITS, testKeyBundle, testPartyKey } from '../../fixtures/key-bundles.js';
import { loadVectors, outcomeOf, type Loose } from '../../fixtures/pq1-vectors.js';

afterEach(() => {
  vi.restoreAllMocks();
});

function isAllZero(buffer: Uint8Array): boolean {
  return buffer.every((byte) => byte === 0);
}

describe('the creator\'s own keychain entry', () => {
  function builder(): CapsaBuilder {
    return new CapsaBuilder(TEST_CREATOR_ID, testKeyBundle(0).privateKeyBundle, TEST_LIMITS)
      .addRecipient(TEST_RECIPIENT_ID)
      .withSubject('s')
      .withExpiration(tomorrow());
  }

  it('is built from the creator\'s own keys and fingerprint', async () => {
    const built = await builder().build([testPartyKey(TEST_CREATOR_ID, 0), testPartyKey(TEST_RECIPIENT_ID, 1)]);
    const entry = built.capsa.keychain.keys.find((candidate) => candidate.party === TEST_CREATOR_ID);
    expect(entry?.fingerprint).toBe(testKeyBundle(0).publicKeyFingerprint);
  });

  it('refuses another valid bundle returned for the creator, with FINGERPRINT_MISMATCH', async () => {
    // A substituted bundle, consistent with its own stated fingerprint: only the creator's local keys expose it
    const substituted = testPartyKey(TEST_CREATOR_ID, 5);
    const outcome = await outcomeOf(() => builder().build([substituted, testPartyKey(TEST_RECIPIENT_ID, 1)]));
    expect(outcome.code).toBe('FINGERPRINT_MISMATCH');
    await expect(builder().build([substituted, testPartyKey(TEST_RECIPIENT_ID, 1)])).rejects.toMatchObject({
      message: SUITE_MESSAGES.FINGERPRINT_MISMATCH,
      statusCode: 0,
      details: { partyId: TEST_CREATOR_ID },
    });
  });

  it.each([undefined, null, '', 7])('refuses a party record whose fingerprint is %j with INVALID_RESPONSE, with no fallback', async (fingerprint) => {
    const recipient = { ...testPartyKey(TEST_RECIPIENT_ID, 1), fingerprint: fingerprint as unknown as string };
    const outcome = await outcomeOf(() => builder().build([testPartyKey(TEST_CREATOR_ID, 0), recipient]));
    expect(outcome.code).toBe('INVALID_RESPONSE');
  });

  it('names the first record without a fingerprint in the order the records are given, in both orders', async () => {
    const creator = { ...testPartyKey(TEST_CREATOR_ID, 0), fingerprint: '' };
    const recipient = { ...testPartyKey(TEST_RECIPIENT_ID, 1), fingerprint: '' };
    await expect(builder().build([recipient, creator])).rejects.toMatchObject({
      code: 'INVALID_RESPONSE',
      details: { partyId: TEST_RECIPIENT_ID },
    });
    await expect(builder().build([creator, recipient])).rejects.toMatchObject({
      code: 'INVALID_RESPONSE',
      details: { partyId: TEST_CREATOR_ID },
    });
  });

  it('refuses a stated fingerprint that is not the computed one with FINGERPRINT_MISMATCH', async () => {
    const recipient = { ...testPartyKey(TEST_RECIPIENT_ID, 1), fingerprint: 'not-a-fingerprint' };
    const outcome = await outcomeOf(() => builder().build([testPartyKey(TEST_CREATOR_ID, 0), recipient]));
    expect(outcome.code).toBe('FINGERPRINT_MISMATCH');
  });

  it('refuses a fingerprint stated for the creator that is not the local one', async () => {
    const creator = { ...testPartyKey(TEST_CREATOR_ID, 0), fingerprint: testKeyBundle(5).publicKeyFingerprint };
    const outcome = await outcomeOf(() => builder().build([creator, testPartyKey(TEST_RECIPIENT_ID, 1)]));
    expect(outcome.code).toBe('FINGERPRINT_MISMATCH');
  });

  it('gives each build its own master key and overwrites it when the build ends', async () => {
    const generated = vi.spyOn(prim, 'generateMasterKey');
    const subject = builder();
    const partyKeys = [testPartyKey(TEST_CREATOR_ID, 0), testPartyKey(TEST_RECIPIENT_ID, 1)];
    const first = await subject.build(partyKeys);
    const second = await subject.build(partyKeys);
    expect(generated).toHaveBeenCalledTimes(2);
    for (const result of generated.mock.results) {
      expect(isAllZero(result.value as Buffer)).toBe(true);
    }
    expect(first.capsa.keyCommitment).not.toBe(second.capsa.keyCommitment);
  });

  it('overwrites the master key when a build fails', async () => {
    const generated = vi.spyOn(prim, 'generateMasterKey');
    const failing = builderWithInternals(TEST_CREATOR_ID, testKeyBundle(0).privateKeyBundle, TEST_LIMITS, {
      allocateIv: () => Buffer.alloc(12, 7),
    })
      .addRecipient(TEST_RECIPIENT_ID)
      .withSubject('s')
      .withBody('b')
      .withExpiration(tomorrow());
    const outcome = await outcomeOf(() => failing.build([testPartyKey(TEST_CREATOR_ID, 0), testPartyKey(TEST_RECIPIENT_ID, 1)]));
    expect(outcome.reason).toBe('DUPLICATE_IV');
    expect(generated).toHaveBeenCalledTimes(1);
    expect(isAllZero(generated.mock.results[0]!.value as Buffer)).toBe(true);
  });
});

describe('the builder\'s test hooks', () => {
  const partyKeys = () => [testPartyKey(TEST_CREATOR_ID, 0), testPartyKey(TEST_RECIPIENT_ID, 1)];
  const constantIv = { allocateIv: () => Buffer.alloc(12, 7) };

  it('cannot be passed to the constructor: a fourth argument is ignored', async () => {
    const Constructor = CapsaBuilder as unknown as new (...args: unknown[]) => CapsaBuilder;
    const built = await new Constructor(TEST_CREATOR_ID, testKeyBundle(0).privateKeyBundle, TEST_LIMITS, {
      ...constantIv,
      recipient: { partyId: TEST_RECIPIENT_ID, permissions: [] },
    })
      .addRecipient(TEST_RECIPIENT_ID)
      .withSubject('s')
      .withBody('b')
      .withExpiration(tomorrow())
      .build(partyKeys());
    // Real random IVs were used, and the recipient has the public builder's `read` permission
    expect(built.capsa.subjectIV).not.toBe(built.capsa.bodyIV);
    expect(built.capsa.keychain.keys.find((entry) => entry.party === TEST_RECIPIENT_ID)?.permissions).toEqual(['read']);
    expect(CapsaBuilder.length).toBe(3);
  });

  it('reach only the one builder constructed inside withBuilderInternals', async () => {
    let second: CapsaBuilder | undefined;
    const first = withBuilderInternals(constantIv, () => {
      const hooked = new CapsaBuilder(TEST_CREATOR_ID, testKeyBundle(0).privateKeyBundle, TEST_LIMITS);
      second = new CapsaBuilder(TEST_CREATOR_ID, testKeyBundle(0).privateKeyBundle, TEST_LIMITS);
      return hooked;
    });
    const later = new CapsaBuilder(TEST_CREATOR_ID, testKeyBundle(0).privateKeyBundle, TEST_LIMITS);
    const finish = (builder: CapsaBuilder) =>
      outcomeOf(() => builder.addRecipient(TEST_RECIPIENT_ID).withSubject('s').withBody('b').withExpiration(tomorrow()).build(partyKeys()));
    expect((await finish(first)).reason).toBe('DUPLICATE_IV');
    expect((await finish(second!)).code).toBeNull();
    expect((await finish(later)).code).toBeNull();
    // An offer that was not taken does not outlive its call
    withBuilderInternals(constantIv, () => undefined);
    const afterUnused = new CapsaBuilder(TEST_CREATOR_ID, testKeyBundle(0).privateKeyBundle, TEST_LIMITS);
    expect((await finish(afterUnused)).code).toBeNull();
  });

  it('are not exported by the builder module', async () => {
    const exported = Object.keys(await import('../../../src/builder/capsa-builder.js'));
    expect(exported.sort()).toEqual(['CapsaBuilder', 'SERVER_LIMITS', 'STRUCTURED_NOT_OBJECT_MESSAGE', 'normalizeMimeType']);
  });
});

describe('deeply nested JSON text', () => {
  const CAPSA_ID = 'capsa_AAAAAAAAAAAAAAAAAAAAAA';
  const nested = (depth: number, inner: string): string => `${'{"a":'.repeat(depth)}${inner}${'}'.repeat(depth)}`;
  const arrays = (depth: number): string => `${'['.repeat(depth)}${']'.repeat(depth)}`;
  /** Alternating arrays and objects, `depth` of them open at once around the number 1. */
  const mixed = (depth: number): string => {
    let opening = '';
    let closing = '';
    for (let level = 0; level < depth; level++) {
      opening += level % 2 === 0 ? '[' : '{"a":';
      closing = (level % 2 === 0 ? ']' : '}') + closing;
    }
    return `${opening}1${closing}`;
  };
  const shapes: Array<[string, (depth: number) => string]> = [
    ['arrays', (depth) => `${'['.repeat(depth)}1${']'.repeat(depth)}`],
    ['objects', (depth) => nested(depth, '1')],
    ['arrays and objects mixed', mixed],
  ];
  const outcomeOfScan = (text: string): unknown => {
    try {
      return duplicateMemberPath(text);
    } catch (error) {
      return error;
    }
  };

  it('has a limit of 64 arrays and objects open at once', () => {
    expect(MAX_JSON_DEPTH).toBe(64);
  });

  describe.each(shapes)('%s', (_name, make) => {
    it('are accepted with exactly 64 open', () => {
      expect(duplicateMemberPath(make(64))).toBeNull();
      expect(parseJsonText(make(64), () => 'VALIDATION_ERROR')).toBeDefined();
    });

    it('are refused with 65 open: not JSON, a JsonTooDeepError and no path', () => {
      expect(() => duplicateMemberPath(make(65))).toThrowError(JsonTooDeepError);
      expect(() => parseJsonText(make(65), () => 'VALIDATION_ERROR')).toThrowError(JsonTooDeepError);
      expect(() => parseJsonBody(Buffer.from(make(65)), () => 'VALIDATION_ERROR')).toThrowError(JsonTooDeepError);
    });
  });

  it('keeps finding a duplicate in text nested up to the limit', () => {
    expect(duplicateMemberPath(nested(MAX_JSON_DEPTH - 1, '{"x":1,"x":2}'))).toHaveLength(MAX_JSON_DEPTH - 1);
  });

  it('is a SyntaxError, and not a SuiteError with the code of an object', () => {
    const error = outcomeOfScan(nested(MAX_JSON_DEPTH + 1, '1'));
    expect(error).toBeInstanceOf(JsonTooDeepError);
    expect(error).toBeInstanceOf(SyntaxError);
    expect(error).not.toBeInstanceOf(SuiteError);
  });

  it('is not JSON even when a duplicate member comes before the point where it gets too deep', () => {
    expect(() => duplicateMemberPath(`{"a":1,"a":2,"b":${arrays(65)}}`)).toThrowError(JsonTooDeepError);
    expect(() => parseJsonText(`{"a":1,"a":2,"b":${arrays(65)}}`, () => 'VALIDATION_ERROR')).toThrowError(JsonTooDeepError);
    // A duplicate in an earlier sibling object, and an escaped lone surrogate, also lose
    expect(() => duplicateMemberPath(`[{"k":1,"k":2},${arrays(65)}]`)).toThrowError(JsonTooDeepError);
    expect(() => duplicateMemberPath(`{"k":"\\ud800","b":${arrays(65)}}`)).toThrowError(JsonTooDeepError);
  });

  it('still reports a duplicate when text that opens exactly 64 follows it', () => {
    expect(duplicateMemberPath(`{"a":1,"a":2,"b":${arrays(MAX_JSON_DEPTH - 1)}}`)).toEqual([]);
  });

  it('is refused for text so deep that the parser itself could run out of stack, without a stack overflow', () => {
    const closed = `${'['.repeat(200_000)}${']'.repeat(200_000)}`;
    expect(() => parseJsonText(closed, () => 'VALIDATION_ERROR')).toThrowError(JsonTooDeepError);
    expect(() => parseJsonBody(closed, () => 'VALIDATION_ERROR')).toThrowError(JsonTooDeepError);
    // The scanner stops at the 65th level, so text that never closes is refused the same way
    expect(() => duplicateMemberPath('['.repeat(200_000))).toThrowError(JsonTooDeepError);
    const objects = `${'{"a":'.repeat(200_000)}1${'}'.repeat(200_000)}`;
    expect(() => parseJsonText(objects, () => 'VALIDATION_ERROR')).toThrowError(JsonTooDeepError);
  });

  it('is refused for a capsa response as INVALID_RESPONSE, a duplicate before it notwithstanding', async () => {
    for (const text of [`{"metadata":${arrays(65)}}`, `{"signatures":[{"algorithm":1,"algorithm":2}],"metadata":${nested(MAX_JSON_DEPTH + 5, '1')}}`]) {
      const get = vi.fn().mockResolvedValue({ data: Buffer.from(text) });
      const service = new CapsaService({ axiosInstance: { get } as unknown as AxiosInstance });
      const error = await service.getCapsa(CAPSA_ID).catch((e: unknown) => e);
      expect(error).toBeInstanceOf(CapsaraCapsaError);
      expect(error).toMatchObject({ code: 'INVALID_RESPONSE', statusCode: 0, details: { capsaId: CAPSA_ID } });
    }
  });

  it('is refused for a private key bundle as INVALID_PRIVATE_KEY', () => {
    expect(() => loadPrivateKeyBundle(`{"a":1,"a":2,"b":${arrays(65)}}`)).toThrowError(expect.objectContaining({ code: 'INVALID_PRIVATE_KEY' }));
    expect(() => loadPrivateKeyBundle(arrays(65))).toThrowError(expect.objectContaining({ code: 'INVALID_PRIVATE_KEY' }));
  });

  it('is refused for a public key bundle read as text as INVALID_PUBLIC_KEY', () => {
    expect(() => suite.validatePublicBundleText(`{"a":1,"a":2,"b":${arrays(65)}}`)).toThrowError(expect.objectContaining({ code: 'INVALID_PUBLIC_KEY' }));
    expect(() => suite.validatePublicBundleText(arrays(65))).toThrowError(expect.objectContaining({ code: 'INVALID_PUBLIC_KEY' }));
  });

  it('is thrown by parseCapsaText itself, and is not a CapsaraCapsaError', () => {
    for (const text of [arrays(65), `{"creatorSigningKeys":${nested(MAX_JSON_DEPTH + 5, '1')}}`, `{"signatures":[${nested(MAX_JSON_DEPTH + 5, '{"x":1,"x":2}')}]}`]) {
      let caught: unknown;
      try {
        parseCapsaText(text, CAPSA_ID);
      } catch (error) {
        caught = error;
      }
      expect(caught).toBeInstanceOf(JsonTooDeepError);
      expect(caught).not.toBeInstanceOf(CapsaraCapsaError);
    }
  });

  it('is only refused at 65: a duplicate inside the 64th level still gets the code of the holding object', () => {
    const deepest = nested(MAX_JSON_DEPTH - 1, '{"x":1,"x":2}');
    expect(() => parseJsonText(deepest, () => 'VALIDATION_ERROR')).toThrowError(SuiteError);
    expect(() => parseCapsaText(`{"signatures":[${nested(MAX_JSON_DEPTH - 3, '{"x":1,"x":2}')}]}`, CAPSA_ID)).toThrowError(
      expect.objectContaining({ code: 'INVALID_SIGNATURE_SET' })
    );
    expect(() => parseCapsaText(`{"metadata":${nested(MAX_JSON_DEPTH - 3, '{"x":1,"x":2}')}}`, CAPSA_ID)).toThrowError(
      expect.objectContaining({ code: 'VALIDATION_ERROR' })
    );
  });
});

describe('strings that are not well-formed Unicode', () => {
  const LONE = String.fromCharCode(0xd800);
  const PAIR = String.fromCharCode(0xd800, 0xdc00);
  /** A raw lone high surrogate immediately before the six-character escape of a low one, in a string value. */
  const joined = `{"a":"${LONE}\\udc00"}`;
  const properPair = `{"a":"${PAIR}"}`;
  const escapedPair = '{"a":"\\ud800\\udc00"}';
  const withMember = (text: string): string => text.replace(/\}\s*$/, `,"note":"${LONE}\\udc00"}`);

  it('is valid text to JSON.parse alone, which is why the check exists', () => {
    expect(() => JSON.parse(joined) as unknown).not.toThrow();
    // The parser joins the two halves into one code point: nothing in its result shows the fault
    expect((JSON.parse(joined) as { a: string }).a).toBe(PAIR);
  });

  it('finds a raw lone surrogate with hasUnpairedSurrogate, and nothing in well-formed text', () => {
    expect(hasUnpairedSurrogate(joined)).toBe(true);
    expect(hasUnpairedSurrogate(LONE)).toBe(true);
    expect(hasUnpairedSurrogate(String.fromCharCode(0xdc00))).toBe(true);
    expect(hasUnpairedSurrogate(String.fromCharCode(0xdc00, 0xd800))).toBe(true);
    expect(hasUnpairedSurrogate(properPair)).toBe(false);
    expect(hasUnpairedSurrogate(escapedPair)).toBe(false);
    expect(hasUnpairedSurrogate('{"a":"plain"}')).toBe(false);
    expect(hasUnpairedSurrogate('')).toBe(false);
  });

  it('is accepted by parseJsonText with a proper pair, raw or escaped', () => {
    expect(parseJsonText(properPair, () => 'VALIDATION_ERROR')).toEqual({ a: PAIR });
    expect(parseJsonText(escapedPair, () => 'VALIDATION_ERROR')).toEqual({ a: PAIR });
  });

  it.each<[string, SuiteCode]>([
    ['VALIDATION_ERROR', 'VALIDATION_ERROR'],
    ['INVALID_PRIVATE_KEY', 'INVALID_PRIVATE_KEY'],
    ['INVALID_PUBLIC_KEY', 'INVALID_PUBLIC_KEY'],
  ])('is refused by parseJsonText with the code of the whole text: %s', (_name, code) => {
    // The code comes from codeFor with the empty path, not from an object inside the text
    const seen: unknown[][] = [];
    const codeFor = (path: unknown[]): SuiteCode => {
      seen.push(path);
      return code;
    };
    expect(() => parseJsonText(joined, codeFor)).toThrowError(expect.objectContaining({ name: 'SuiteError', code }));
    expect(seen).toEqual([[]]);
  });

  it('is refused before a syntax error and before text that nests too deep', () => {
    const syntaxError = `{"a":"${LONE}\\udc00",}`;
    expect(() => parseJsonText(syntaxError, () => 'VALIDATION_ERROR')).toThrowError(SuiteError);
    const tooDeep = `{"a":"${LONE}\\udc00","b":${'['.repeat(65)}${']'.repeat(65)}}`;
    expect(() => parseJsonText(tooDeep, () => 'VALIDATION_ERROR')).toThrowError(SuiteError);
    expect(() => parseJsonText(tooDeep, () => 'VALIDATION_ERROR')).not.toThrowError(JsonTooDeepError);
    expect(() => parseJsonText(`${LONE}${'['.repeat(200_000)}`, () => 'INVALID_PUBLIC_KEY')).toThrowError(
      expect.objectContaining({ code: 'INVALID_PUBLIC_KEY' })
    );
  });

  it('is refused for capsa text with VALIDATION_ERROR', () => {
    for (const body of [joined, withMember('{"id":"x"}')]) {
      const error = ((): unknown => {
        try {
          parseCapsaText(body, 'capsa_AAAAAAAAAAAAAAAAAAAAAA');
        } catch (e) {
          return e;
        }
        return undefined;
      })();
      expect(error).toBeInstanceOf(CapsaraCapsaError);
      expect(error).toMatchObject({ code: 'VALIDATION_ERROR', statusCode: 0 });
    }
  });

  it('is refused by parseJsonBody when the body is given as text', () => {
    expect(() => parseJsonBody(joined, () => 'VALIDATION_ERROR')).toThrowError(expect.objectContaining({ name: 'SuiteError', code: 'VALIDATION_ERROR' }));
  });

  it('is refused for a private key bundle text with INVALID_PRIVATE_KEY', () => {
    const text = withMember(testKeyBundle(0).privateKeyBundle);
    expect(text).not.toBe(testKeyBundle(0).privateKeyBundle);
    expect(() => JSON.parse(text) as unknown).not.toThrow();
    expect(() => loadPrivateKeyBundle(text)).toThrowError(
      expect.objectContaining({ name: 'SuiteError', code: 'INVALID_PRIVATE_KEY', detail: 'the text is not well-formed Unicode' })
    );
    // The same bundle without the added member loads
    expect(() => loadPrivateKeyBundle(testKeyBundle(0).privateKeyBundle)).not.toThrow();
  });

  it('is refused for a public key bundle text with INVALID_PUBLIC_KEY', () => {
    const original = JSON.stringify(testKeyBundle(0).publicKeyBundle);
    const text = withMember(original);
    expect(text).not.toBe(original);
    expect(() => JSON.parse(text) as unknown).not.toThrow();
    expect(() => suite.validatePublicBundleText(text)).toThrowError(
      expect.objectContaining({ name: 'SuiteError', code: 'INVALID_PUBLIC_KEY', detail: 'the text is not well-formed Unicode' })
    );
    expect(() => suite.validatePublicBundleText(original)).not.toThrow();
  });

  it('keeps the code of the holding object for a lone surrogate written only as an escape', () => {
    expect(() => parseCapsaText('{"metadata":{"k":"\\ud800"}}', 'capsa_AAAAAAAAAAAAAAAAAAAAAA')).toThrowError(
      expect.objectContaining({ code: 'VALIDATION_ERROR' })
    );
    expect(() => parseCapsaText('{"signatures":[{"k":"\\udc00"}]}', 'capsa_AAAAAAAAAAAAAAAAAAAAAA')).toThrowError(
      expect.objectContaining({ code: 'INVALID_SIGNATURE_SET' })
    );
    expect(() => parseCapsaText('{"creatorSigningKeys":{"k":"\\ud800"}}', 'capsa_AAAAAAAAAAAAAAAAAAAAAA')).toThrowError(
      expect.objectContaining({ code: 'INVALID_PUBLIC_KEY' })
    );
  });
});

describe('text that is not one well-formed JSON value', () => {
  // The rule about member names and surrogates is a rule about JSON text. Text with a syntax
  // error anywhere is not JSON text, whatever duplicate or escaped surrogate comes before it.
  const NOT_JSON = [
    ['a duplicate, then truncated text', '{"a":1,"a":2'],
    ['a duplicate, then text after the value', '{"a":1,"a":2} x'],
    ['a duplicate, then a misspelt literal', '{"a":1,"a":tru}'],
    ['a duplicate, then a malformed number', '{"a":1,"a":01}'],
    ['an unpaired surrogate, then a syntax error', '{"a":"\\udc00",}'],
  ] as const;

  it.each(NOT_JSON)('%s: the parser\'s error, never the code of an object', (_name, text) => {
    let caught: unknown;
    try {
      parseJsonText(text, () => 'VALIDATION_ERROR');
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(SyntaxError);
    expect(caught).not.toBeInstanceOf(SuiteError);
  });

  it.each(NOT_JSON)('%s: INVALID_RESPONSE as a capsa response, INVALID_PRIVATE_KEY as a private bundle, INVALID_PUBLIC_KEY as a public bundle', async (_name, text) => {
    const get = vi.fn().mockResolvedValue({ data: Buffer.from(text) });
    const service = new CapsaService({ axiosInstance: { get } as unknown as AxiosInstance });
    await expect(service.getCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA')).rejects.toMatchObject({ code: 'INVALID_RESPONSE' });
    expect(() => loadPrivateKeyBundle(text)).toThrowError(expect.objectContaining({ code: 'INVALID_PRIVATE_KEY' }));
    expect(() => suite.validatePublicBundleText(text)).toThrowError(expect.objectContaining({ code: 'INVALID_PUBLIC_KEY' }));
  });

  it('the same faults in well-formed text are refused with a SuiteError', () => {
    expect(() => parseJsonText('{"a":1,"a":2}', () => 'VALIDATION_ERROR')).toThrowError(SuiteError);
    expect(() => parseJsonText('{"a":"\\udc00"}', () => 'VALIDATION_ERROR')).toThrowError(SuiteError);
    expect(parseJsonText(' {"a":1,"b":[true,null]} \n', () => 'VALIDATION_ERROR')).toEqual({ a: 1, b: [true, null] });
  });
});

describe('key material lifetime', () => {
  it('a loaded private key bundle does not keep the text it was loaded from', () => {
    const text = testKeyBundle(0).privateKeyBundle;
    const loaded = loadPrivateKeyBundle(text);
    expect(Object.values(loaded)).not.toContain(text);
    expect(JSON.stringify(loaded, (_key, value: unknown) => (Buffer.isBuffer(value) ? undefined : value))).not.toContain('mlKem1024Seed');
  });

  it('zeroPrivateKeyBundle overwrites the seeds and scalars', () => {
    const loaded = loadPrivateKeyBundle(testKeyBundle(0).privateKeyBundle);
    zeroPrivateKeyBundle(loaded);
    expect(Object.values(loaded.keys).every((value) => isAllZero(value))).toBe(true);
  });

  it('a stateless decryptCapsa overwrites the private values it loaded from text', async () => {
    const capsa = await buildTestCapsa();
    const parsed = vi.spyOn(suite, 'parsePrivateBundle');
    const opened = decryptCapsa(capsa.response(), testKeyBundle(1).privateKeyBundle, {
      requestedId: capsa.built.capsa.packageId,
      partyId: TEST_RECIPIENT_ID,
      previousPrivateKeys: [testKeyBundle(2).privateKeyBundle],
    });
    expect(opened.subject).toBe('Test subject');
    expect(parsed).toHaveBeenCalledTimes(2);
    for (const result of parsed.mock.results) {
      const keys = (result.value as { keys: Record<string, Buffer> }).keys;
      expect(Object.values(keys).every((value) => isAllZero(value))).toBe(true);
    }
  });

  it('a bundle the caller loaded is left intact by decryptCapsa', async () => {
    const capsa = await buildTestCapsa();
    const loaded = loadPrivateKeyBundle(testKeyBundle(1).privateKeyBundle);
    const options = { requestedId: capsa.built.capsa.packageId, partyId: TEST_RECIPIENT_ID };
    decryptCapsa(capsa.response(), loaded, options);
    expect(isAllZero(loaded.keys.mlKemSeed)).toBe(false);
    expect(decryptCapsa(capsa.response(), loaded, options).body).toBe('Test body');
  });

  it.each(['KEY_DECRYPTION_FAILED', 'CONTENT_DECRYPTION_FAILED'])(
    'the unwrapped master key is overwritten when a signed capsa then fails with %s',
    (code) => {
      // Validly signed capsas that fail after the unwrap (key commitment, content decryption) exist only in the vectors
      const vectors = (loadVectors('negative').vectors as Loose[]).filter(
        (vector) => vector.operation === 'decrypt-capsa' && vector.expectedCode === code && vector.input.capsa !== undefined
      );
      expect(vectors.length).toBeGreaterThan(0);
      let unwrapped = 0;
      for (const vector of vectors) {
        const unwrap = vi.spyOn(suite, 'unwrapMasterKey');
        const input = vector.input;
        expect(() =>
          decryptCapsa(input.capsa, input.privateKeyBundle, { requestedId: input.requestedId, partyId: input.partyId })
        ).toThrowError(expect.objectContaining({ code }));
        for (const result of unwrap.mock.results) {
          if (Buffer.isBuffer(result.value)) {
            unwrapped++;
            expect(isAllZero(result.value), vector.id).toBe(true);
          }
        }
        unwrap.mockRestore();
      }
      // At least one of them got as far as holding a master key
      expect(unwrapped).toBeGreaterThan(0);
    }
  );
});

describe('a fetched capsa', () => {
  function serviceReturning(body: unknown): CapsaService {
    const get = vi.fn().mockResolvedValue({ data: Buffer.from(JSON.stringify(body)) });
    return new CapsaService({ axiosInstance: { get } as unknown as AxiosInstance });
  }

  it('without keychain.digests is SIGNATURE_VERIFICATION_FAILED, even with its complete keychain', async () => {
    const capsa = await buildTestCapsa();
    const id = capsa.built.capsa.packageId;
    const { packageId: _packageId, ...upload } = capsa.built.capsa;
    // The shape of a capsa just built locally: every entry, no digests. It verifies as a local
    // object, and must not when it is what a server answered.
    const local = {
      ...upload,
      id,
      creator: capsa.creatorId,
      creatorSigningKeys: suite.creatorSigningKeysOf(suite.validatePublicBundle(capsa.creatorKeyBundle)),
    };
    const key = testKeyBundle(1).privateKeyBundle;
    expect(decryptCapsa(local, key, { requestedId: id, partyId: TEST_RECIPIENT_ID, localKeychain: true }).subject).toBe('Test subject');
    // Without the caller saying it is local, the same object is refused: absence never selects the rule
    const direct = await outcomeOf(() => decryptCapsa(local, key, { requestedId: id, partyId: TEST_RECIPIENT_ID }));
    expect(direct.code).toBe('SIGNATURE_VERIFICATION_FAILED');
    for (const digests of [[], 'x', null, {}]) {
      const response = capsa.response();
      (response.keychain as { digests?: unknown }).digests = digests;
      const refused = await outcomeOf(() => decryptCapsa(response, key, { requestedId: id, partyId: TEST_RECIPIENT_ID }));
      expect(refused.code, JSON.stringify(digests)).toBe('SIGNATURE_VERIFICATION_FAILED');
    }
    const outcome = await outcomeOf(() => serviceReturning(local).getDecryptedCapsa(id, key, { partyId: TEST_RECIPIENT_ID }));
    expect(outcome.code).toBe('SIGNATURE_VERIFICATION_FAILED');
    const withDigests = await serviceReturning(capsa.response()).getDecryptedCapsa(id, key, { partyId: TEST_RECIPIENT_ID });
    expect(withDigests.subject).toBe('Test subject');
  });
});

describe('capsa IDs in URL paths', () => {
  const BAD_IDS = ['', 'capsa_123', '../party/keys', 'capsa_AAAAAAAAAAAAAAAAAAAAAA/audit', 'capsa_AAAAAAAAAAAAAAAAAAAAAA?x=1', 'capsa_AAAAAAAAAAAAAAAAAAAAAA\n'];

  it.each(BAD_IDS)('refuses %j before any request', async (id) => {
    const http = { get: vi.fn(), post: vi.fn(), delete: vi.fn() };
    const axiosInstance = http as unknown as AxiosInstance;
    const capsas = new CapsaService({ axiosInstance });
    const audit = new AuditService({ axiosInstance });
    const downloads = new DownloadService({
      axiosInstance,
      blobClient: axiosInstance,
      retryConfig: { maxRetries: 0, baseDelay: 1, maxDelay: 1, enableLogging: false, logger: { log: () => {} } },
      logger: { log: () => {} },
    });
    const calls: Array<() => Promise<unknown>> = [
      () => capsas.getCapsa(id),
      () => capsas.deleteCapsa(id),
      () => capsas.getDecryptedCapsa(id, testKeyBundle(0).privateKeyBundle),
      () => audit.getAuditEntries(id),
      () => audit.createAuditEntry(id, { action: 'log' }),
      () => downloads.getFileDownloadUrl(id, 'file_x.enc'),
    ];
    for (const call of calls) {
      await expect(call()).rejects.toMatchObject({ code: 'VALIDATION_ERROR', statusCode: 0, message: INVALID_CAPSA_ID_MESSAGE });
    }
    expect(http.get).not.toHaveBeenCalled();
    expect(http.post).not.toHaveBeenCalled();
    expect(http.delete).not.toHaveBeenCalled();
  });
});

describe('a downloaded file', () => {
  async function fileCapsa() {
    const content = Buffer.alloc(600, 'a');
    const capsa = await buildTestCapsa({ files: [{ filename: 'a.txt', content, mimetype: 'text/plain' }] });
    const id = capsa.built.capsa.packageId;
    const opened = decryptCapsa(capsa.response(), testKeyBundle(1).privateKeyBundle, { requestedId: id, partyId: TEST_RECIPIENT_ID });
    const file = opened.files[0]!;
    return { content, id, file, blob: capsa.built.files[0]!.data, masterKey: opened._masterKey };
  }

  it('is not decrypted or decompressed when its bytes are not the signed ones', async () => {
    const { id, file, blob, masterKey } = await fileCapsa();
    const decrypt = vi.spyOn(prim, 'aesGcmDecrypt');
    const hash = vi.spyOn(prim, 'computeHash');
    const context = { capsaId: id, fileId: file.fileId };

    const flipped = Buffer.from(blob);
    flipped[0] = flipped[0]! ^ 1;
    await expect(decryptFileBlob(masterKey, file, flipped, context)).rejects.toMatchObject({ code: 'FILE_HASH_MISMATCH' });
    expect(hash).toHaveBeenCalledTimes(1);
    expect(decrypt).not.toHaveBeenCalled();

    // A blob of another length is refused before it is even hashed
    for (const wrongLength of [blob.subarray(0, blob.length - 1), Buffer.concat([blob, Buffer.alloc(1)])]) {
      await expect(decryptFileBlob(masterKey, file, wrongLength, context)).rejects.toMatchObject({
        code: 'FILE_HASH_MISMATCH',
        details: { capsaId: id, fileId: file.fileId },
      });
    }
    expect(hash).toHaveBeenCalledTimes(1);
    expect(decrypt).not.toHaveBeenCalled();

    const opened = await decryptFileBlob(masterKey, file, blob, context);
    expect(opened.length).toBe(600);
    expect(decrypt).toHaveBeenCalledTimes(1);
  });

  it('is fetched as a stream and bounded by the signed size', async () => {
    const { content, id, file, blob, masterKey } = await fileCapsa();
    const blobGet = vi.fn().mockResolvedValue({ data: blob });
    const apiGet = vi.fn().mockResolvedValue({ data: { downloadUrl: 'https://blob.example/x', expiresAt: 'later' } });
    const service = new DownloadService({
      axiosInstance: { get: apiGet } as unknown as AxiosInstance,
      blobClient: { get: blobGet } as unknown as AxiosInstance,
      retryConfig: { maxRetries: 0, baseDelay: 1, maxDelay: 1, enableLogging: false, logger: { log: () => {} } },
      logger: { log: () => {} },
    });
    const result = await service.downloadAndDecryptFile(id, file.fileId, masterKey, file);
    expect(result.data.equals(content)).toBe(true);
    expect(result.filename).toBe('a.txt');
    expect(blobGet).toHaveBeenCalledWith('https://blob.example/x', { responseType: 'stream' });

    // A body longer than the signed size is refused by the SDK's own count, before hashing
    const hash = vi.spyOn(prim, 'computeHash');
    blobGet.mockResolvedValueOnce({ data: Buffer.concat([blob, Buffer.alloc(1)]) });
    await expect(service.downloadAndDecryptFile(id, file.fileId, masterKey, file)).rejects.toMatchObject({
      code: 'FILE_HASH_MISMATCH',
      details: { capsaId: id, fileId: file.fileId },
    });
    expect(hash).not.toHaveBeenCalled();
    // Any other transport failure stays DOWNLOAD_FAILED
    blobGet.mockRejectedValueOnce(new Error('socket hang up'));
    await expect(service.downloadAndDecryptFile(id, file.fileId, masterKey, file)).rejects.toMatchObject({ code: 'DOWNLOAD_FAILED' });
  });

  it('has a file name that is valid UTF-8, or none', () => {
    const masterKey = prim.generateMasterKey();
    const good = prim.encryptAES(Buffer.from('résumé.pdf', 'utf-8'), masterKey);
    expect(decryptFilename(good.encryptedData, masterKey, good.iv, good.authTag)).toBe('résumé.pdf');
    // 0xC3 0x28 is not UTF-8: it is refused, not turned into U+FFFD
    const bad = prim.encryptAES(Buffer.from([0x61, 0xc3, 0x28]), masterKey);
    expect(() => decryptFilename(bad.encryptedData, masterKey, bad.iv, bad.authTag)).toThrow(/not valid UTF-8/);
  });
});
