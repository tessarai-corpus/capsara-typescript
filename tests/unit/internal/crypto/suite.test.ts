/// <reference types="vitest/globals" />
/**
 * Tests for the parts of the CAPSARA-PQ1 composition that the vector tests do not reach directly
 * @module tests/unit/internal/crypto/suite.test
 *
 * Tests shapeRule (old shapes and other suites), parseJsonBody (a response body read as bytes or
 * text), normalizeMimeType and allIvs. Digests, the canonical string, the wrap and the KEM are
 * covered by tests/vectors.
 */

import { normalizeMimeType } from '../../../../src/builder/capsa-builder.js';
import type { JsonPath } from '../../../../src/internal/crypto/json-text.js';
import {
  SUITE_MESSAGES,
  SuiteError,
  TextEncodingError,
  VALIDATION_MESSAGES,
  allIvs,
  capsaFaultCode,
  creatorSigningKeysOf,
  encryptionKeysInput,
  fingerprintInput,
  fingerprintOf,
  fingerprintOfSigning,
  parseJsonBody,
  shapeRule,
  signingKeysInput,
  validateCreatorSigningKeys,
  validatePublicBundle,
  type SuiteCode,
} from '../../../../src/internal/crypto/suite.js';
import { testKeyBundle } from '../../../fixtures/key-bundles.js';

/** Runs `action` and returns what it throws; fails when it does not throw. */
function thrownBy(action: () => unknown): unknown {
  try {
    action();
  } catch (error) {
    return error;
  }
  throw new Error('expected the action to throw');
}

describe('shapeRule', () => {
  const current = { version: '3.0.0', suite: 'CAPSARA-PQ1' };

  it('should return null for version 3.0.0 of CAPSARA-PQ1', () => {
    expect(shapeRule(current)).toBeNull();
    expect(shapeRule({ ...current, id: 'capsa_AAAAAAAAAAAAAAAAAAAAAA', signatures: [] })).toBeNull();
  });

  describe('Check 1: a legacy signature member', () => {
    it('should return old even when the version and the suite are right', () => {
      expect(shapeRule({ ...current, signature: { algorithm: 'RS256' } })).toBe('old');
    });

    it('should return old whatever the value of the member is', () => {
      expect(shapeRule({ ...current, signature: null })).toBe('old');
      expect(shapeRule({ ...current, signature: undefined })).toBe('old');
    });

    it('should come before every later check', () => {
      expect(shapeRule({ version: 3, suite: 'CAPSARA-PQ1', signature: {} })).toBe('old');
      expect(shapeRule({ version: '4.0.0', suite: 'OTHER', signature: {} })).toBe('old');
    });
  });

  describe('Checks 2 to 5: the version', () => {
    it('should return old when there is no version', () => {
      expect(shapeRule({ suite: 'CAPSARA-PQ1' })).toBe('old');
      expect(shapeRule({})).toBe('old');
    });

    it('should return malformed for a numeric version', () => {
      expect(shapeRule({ ...current, version: 3 })).toBe('malformed');
    });

    it('should return malformed for a version that is another non-string value', () => {
      expect(shapeRule({ ...current, version: null })).toBe('malformed');
      expect(shapeRule({ ...current, version: ['3.0.0'] })).toBe('malformed');
    });

    it.each(['2.0.1', '1.0.0', '0.9.0', '2.99999.99999'])('should return old for the earlier version "%s"', (version) => {
      expect(shapeRule({ ...current, version })).toBe('old');
    });

    it('should return old for an earlier version even without a suite or with another suite', () => {
      expect(shapeRule({ version: '2.0.1' })).toBe('old');
      expect(shapeRule({ version: '2.0.1', suite: 'OTHER' })).toBe('old');
    });

    it.each(['3.1.0', '4.0.0', 'banana', '3.0.1', '3.0', '', '3.0.0 '])('should return unsupported for the version "%s"', (version) => {
      expect(shapeRule({ ...current, version })).toBe('unsupported');
    });

    it('should return unsupported for an unknown version before it looks at the suite', () => {
      expect(shapeRule({ version: '3.1.0' })).toBe('unsupported');
      expect(shapeRule({ version: 'banana', suite: 7 })).toBe('unsupported');
    });
  });

  describe('Checks 6 to 8: the suite', () => {
    it('should return old for version 3.0.0 without a suite', () => {
      expect(shapeRule({ version: '3.0.0' })).toBe('old');
    });

    it('should return malformed for a numeric suite', () => {
      expect(shapeRule({ ...current, suite: 1 })).toBe('malformed');
    });

    it('should return malformed for a suite that is another non-string value', () => {
      expect(shapeRule({ ...current, suite: null })).toBe('malformed');
    });

    it.each(['CAPSARA-PQ2', 'capsara-pq1', 'RSA-4096', ''])('should return unsupported for the suite "%s"', (suite) => {
      expect(shapeRule({ ...current, suite })).toBe('unsupported');
    });
  });
});

describe('parseJsonBody', () => {
  const text = '{"id":"capsa_AAAAAAAAAAAAAAAAAAAAAA","files":[{"size":1}],"label":"café"}';
  const expected = { id: 'capsa_AAAAAAAAAAAAAAAAAAAAAA', files: [{ size: 1 }], label: 'café' };

  describe('Accepted Inputs', () => {
    it('should parse a Buffer', () => {
      expect(parseJsonBody(Buffer.from(text, 'utf8'), capsaFaultCode)).toEqual(expected);
    });

    it('should parse a string', () => {
      expect(parseJsonBody(text, capsaFaultCode)).toEqual(expected);
    });

    it('should parse an ArrayBuffer', () => {
      const bytes = new TextEncoder().encode(text);
      const body = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);

      expect(body).toBeInstanceOf(ArrayBuffer);
      expect(parseJsonBody(body, capsaFaultCode)).toEqual(expected);
    });

    it('should parse a plain Uint8Array', () => {
      expect(parseJsonBody(new TextEncoder().encode(text), capsaFaultCode)).toEqual(expected);
    });

    it('should parse JSON that is not an object', () => {
      expect(parseJsonBody('[1,2]', capsaFaultCode)).toEqual([1, 2]);
      expect(parseJsonBody(Buffer.from('null'), capsaFaultCode)).toBeNull();
    });
  });

  describe('Inputs That Were Not Read as Bytes or Text', () => {
    it.each([
      ['an object', { id: 'capsa_AAAAAAAAAAAAAAAAAAAAAA' }],
      ['an array', [1, 2]],
      ['null', null],
      ['undefined', undefined],
      ['a number', 42],
    ])('should throw an error that is not a SuiteError for %s', (_label, body) => {
      const error = thrownBy(() => parseJsonBody(body, capsaFaultCode));

      expect(error).toBeInstanceOf(Error);
      expect(error).not.toBeInstanceOf(SuiteError);
    });

    it('should not ask for a fault code', () => {
      const codeFor = vi.fn((): SuiteCode => 'VALIDATION_ERROR');

      expect(() => parseJsonBody({}, codeFor)).toThrow();
      expect(codeFor).not.toHaveBeenCalled();
    });
  });

  describe('Text That Is Not JSON', () => {
    it('should throw an error that is not a SuiteError', () => {
      for (const body of ['not json', '{"a":1,', '', Buffer.from('<html></html>')]) {
        const error = thrownBy(() => parseJsonBody(body, capsaFaultCode));

        expect(error).toBeInstanceOf(SyntaxError);
        expect(error).not.toBeInstanceOf(SuiteError);
      }
    });
  });

  describe('Invalid UTF-8', () => {
    const invalid = Buffer.concat([Buffer.from('{"a":"'), Buffer.from([0xff]), Buffer.from('"}')]);

    it('should throw a SuiteError with the code codeFor([]) returns', () => {
      const paths: JsonPath[] = [];
      const codeFor = (path: JsonPath): SuiteCode => {
        paths.push(path);
        return 'INVALID_PUBLIC_KEY';
      };

      const error = thrownBy(() => parseJsonBody(invalid, codeFor));

      expect(error).toBeInstanceOf(SuiteError);
      expect((error as SuiteError).code).toBe('INVALID_PUBLIC_KEY');
      expect((error as SuiteError).message).toBe(SUITE_MESSAGES.INVALID_PUBLIC_KEY);
      expect(paths).toEqual([[]]);
    });

    it('should be VALIDATION_ERROR for a capsa, with a message that says so', () => {
      const error = thrownBy(() => parseJsonBody(invalid, capsaFaultCode));

      expect(error).toBeInstanceOf(SuiteError);
      expect((error as SuiteError).code).toBe(capsaFaultCode([]));
      expect((error as SuiteError).code).toBe('VALIDATION_ERROR');
      expect((error as SuiteError).message).toBe(VALIDATION_MESSAGES.notWellFormed);
    });

    it('should throw a TextEncodingError, with the code for the whole text', () => {
      const error = thrownBy(() => parseJsonBody(Buffer.from([0xff]), capsaFaultCode));

      expect(error).toBeInstanceOf(TextEncodingError);
      expect((error as TextEncodingError).code).toBe(capsaFaultCode([]));
      expect((error as TextEncodingError).message).toBe(VALIDATION_MESSAGES.notWellFormed);
    });

    it('should refuse invalid UTF-8 in an ArrayBuffer the same way', () => {
      const body = invalid.buffer.slice(invalid.byteOffset, invalid.byteOffset + invalid.byteLength);
      const error = thrownBy(() => parseJsonBody(body, capsaFaultCode));

      expect(error).toBeInstanceOf(SuiteError);
      expect((error as SuiteError).code).toBe('VALIDATION_ERROR');
    });
  });

  describe('Duplicate Member Names and Unpaired Surrogates', () => {
    it('should refuse a duplicate at the root with VALIDATION_ERROR and the duplicate-member message', () => {
      const error = thrownBy(() => parseJsonBody(Buffer.from('{"id":"a","id":"b"}'), capsaFaultCode));

      expect(error).toBeInstanceOf(SuiteError);
      expect((error as SuiteError).code).toBe('VALIDATION_ERROR');
      expect((error as SuiteError).message).toBe(VALIDATION_MESSAGES.duplicateMember);
    });

    it('should give codeFor the path of the object that holds the fault', () => {
      const paths: JsonPath[] = [];
      const codeFor = (path: JsonPath): SuiteCode => {
        paths.push(path);
        return 'INVALID_KEYCHAIN';
      };

      const error = thrownBy(() => parseJsonBody('{"keychain":{"keys":[{"party":"a"},{"iv":"x","iv":"y"}]}}', codeFor));

      expect((error as SuiteError).code).toBe('INVALID_KEYCHAIN');
      expect((error as SuiteError).message).toBe(SUITE_MESSAGES.INVALID_KEYCHAIN);
      expect(paths).toEqual([['keychain', 'keys', 1]]);
    });

    it('should refuse a duplicate inside creatorSigningKeys with INVALID_PUBLIC_KEY', () => {
      const error = thrownBy(() => parseJsonBody('{"creatorSigningKeys":{"encryptionKeysHash":"00","encryptionKeysHash":"00"}}', capsaFaultCode));

      expect(error).toBeInstanceOf(SuiteError);
      expect((error as SuiteError).code).toBe('INVALID_PUBLIC_KEY');
      expect((error as SuiteError).message).toBe(SUITE_MESSAGES.INVALID_PUBLIC_KEY);
    });

    it('should refuse a duplicate inside creatorKeyBundle with VALIDATION_ERROR like any other object', () => {
      const error = thrownBy(() => parseJsonBody('{"creatorKeyBundle":{"suite":"CAPSARA-PQ1","suite":"CAPSARA-PQ1"}}', capsaFaultCode));

      expect(error).toBeInstanceOf(SuiteError);
      expect((error as SuiteError).code).toBe('VALIDATION_ERROR');
      expect((error as SuiteError).message).toBe(VALIDATION_MESSAGES.duplicateMember);
    });

    it('should refuse a duplicate inside a signatures element with INVALID_SIGNATURE_SET', () => {
      const body = '{"signatures":[{"algorithm":"ML-DSA-87","signature":"a"},{"algorithm":"x","algorithm":"y"}]}';
      const error = thrownBy(() => parseJsonBody(body, capsaFaultCode));

      expect(error).toBeInstanceOf(SuiteError);
      expect((error as SuiteError).code).toBe('INVALID_SIGNATURE_SET');
      expect((error as SuiteError).message).toBe(SUITE_MESSAGES.INVALID_SIGNATURE_SET);
    });

    it('should refuse a duplicate signatures or creatorSigningKeys member of the capsa itself with VALIDATION_ERROR', () => {
      for (const body of ['{"signatures":[],"signatures":[]}', '{"creatorSigningKeys":{},"creatorSigningKeys":{}}']) {
        const error = thrownBy(() => parseJsonBody(body, capsaFaultCode));

        expect((error as SuiteError).code).toBe('VALIDATION_ERROR');
      }
    });

    it('should refuse an escaped unpaired surrogate with the code of the object that holds it', () => {
      const error = thrownBy(() => parseJsonBody(String.raw`{"metadata":{"label":"\ud800"}}`, capsaFaultCode));

      expect(error).toBeInstanceOf(SuiteError);
      expect((error as SuiteError).code).toBe('VALIDATION_ERROR');
    });

    it('should give an escaped unpaired surrogate under a VALIDATION_ERROR holder the not-well-formed message', () => {
      const error = thrownBy(() => parseJsonBody(String.raw`{"metadata":{"label":"\ud800"}}`, capsaFaultCode));

      expect((error as SuiteError).code).toBe('VALIDATION_ERROR');
      expect((error as SuiteError).message).toBe(VALIDATION_MESSAGES.notWellFormed);
      expect((error as SuiteError).message).not.toBe(VALIDATION_MESSAGES.duplicateMember);
    });

    it('should give an escaped unpaired surrogate in a member name the not-well-formed message', () => {
      const error = thrownBy(() => parseJsonBody(String.raw`{"\udc00":1}`, capsaFaultCode));

      expect((error as SuiteError).message).toBe(VALIDATION_MESSAGES.notWellFormed);
    });

    it('should refuse a raw lone surrogate followed by an escaped low surrogate with a TextEncodingError', () => {
      // JSON.parse alone would join the two into one character and accept the text
      const text = '{"x":"' + '\ud800' + '\\udc00"}';

      expect(() => JSON.parse(text)).not.toThrow();
      const error = thrownBy(() => parseJsonBody(text, capsaFaultCode));

      expect(error).toBeInstanceOf(TextEncodingError);
      expect((error as TextEncodingError).code).toBe('VALIDATION_ERROR');
      expect((error as TextEncodingError).message).toBe(VALIDATION_MESSAGES.notWellFormed);
    });

    it('should refuse a raw lone surrogate with the code for the whole text', () => {
      const error = thrownBy(() => parseJsonBody('{"x":"\ud800"}', () => 'INVALID_PUBLIC_KEY'));

      expect(error).toBeInstanceOf(TextEncodingError);
      expect((error as TextEncodingError).code).toBe('INVALID_PUBLIC_KEY');
      expect((error as TextEncodingError).message).toBe(SUITE_MESSAGES.INVALID_PUBLIC_KEY);
    });

    it('should keep the duplicate-member message for a real duplicate', () => {
      const error = thrownBy(() => parseJsonBody('{"a":1,"a":2}', capsaFaultCode));

      expect((error as SuiteError).message).toBe(VALIDATION_MESSAGES.duplicateMember);
    });

    it('should accept a valid surrogate pair', () => {
      expect(parseJsonBody(String.raw`{"label":"😀"}`, capsaFaultCode)).toEqual({ label: '\u{1F600}' });
    });
  });
});

describe('capsaFaultCode', () => {
  it('should be VALIDATION_ERROR for the capsa itself and for most of its objects', () => {
    expect(capsaFaultCode([])).toBe('VALIDATION_ERROR');
    expect(capsaFaultCode(['metadata'])).toBe('VALIDATION_ERROR');
    expect(capsaFaultCode(['keychain', 'keys', 0])).toBe('VALIDATION_ERROR');
    expect(capsaFaultCode(['files', 2])).toBe('VALIDATION_ERROR');
  });

  it('should be INVALID_PUBLIC_KEY inside creatorSigningKeys', () => {
    expect(capsaFaultCode(['creatorSigningKeys'])).toBe('INVALID_PUBLIC_KEY');
    expect(capsaFaultCode(['creatorSigningKeys', 'nested'])).toBe('INVALID_PUBLIC_KEY');
  });

  it('should be VALIDATION_ERROR inside creatorKeyBundle, which a capsa no longer has', () => {
    expect(capsaFaultCode(['creatorKeyBundle'])).toBe('VALIDATION_ERROR');
    expect(capsaFaultCode(['creatorKeyBundle', 'nested'])).toBe('VALIDATION_ERROR');
  });

  it('should be INVALID_SIGNATURE_SET inside an element of signatures, not for signatures itself', () => {
    expect(capsaFaultCode(['signatures', 0])).toBe('INVALID_SIGNATURE_SET');
    expect(capsaFaultCode(['signatures', 1, 'nested'])).toBe('INVALID_SIGNATURE_SET');
    expect(capsaFaultCode(['signatures'])).toBe('VALIDATION_ERROR');
    expect(capsaFaultCode(['signatures', 'nested'])).toBe('VALIDATION_ERROR');
  });
});

describe('the two-level bundle fingerprint', () => {
  const keys = validatePublicBundle(testKeyBundle(0).publicKeyBundle);

  it('should have inputs of 1693, 2717 and 88 bytes', () => {
    expect(encryptionKeysInput(keys)).toHaveLength(1693);
    expect(signingKeysInput(keys)).toHaveLength(2717);
    expect(fingerprintInput(keys)).toHaveLength(88);
  });

  it('should equal the fingerprint the receiver computes from creatorSigningKeys', () => {
    const signing = validateCreatorSigningKeys(creatorSigningKeysOf(keys));

    expect(fingerprintOfSigning(signing)).toBe(fingerprintOf(keys));
    expect(fingerprintOf(keys)).toBe(testKeyBundle(0).publicKeyFingerprint);
  });

  it('should differ between two bundles', () => {
    expect(fingerprintOf(validatePublicBundle(testKeyBundle(1).publicKeyBundle))).not.toBe(fingerprintOf(keys));
  });
});

describe('validateCreatorSigningKeys', () => {
  const valid = creatorSigningKeysOf(validatePublicBundle(testKeyBundle(0).publicKeyBundle));

  it('should accept the signing keys of a bundle and decode them', () => {
    const decoded = validateCreatorSigningKeys(valid);

    expect(decoded.mlDsa).toHaveLength(2592);
    expect(decoded.ecdsa).toHaveLength(97);
    expect(decoded.encHash).toHaveLength(32);
  });

  it.each<[string, unknown]>([
    ['null', null],
    ['a string', JSON.stringify(valid)],
    ['an array', []],
    ['an empty object', {}],
    ['a missing member', { mlDsa87PublicKey: valid.mlDsa87PublicKey, ecdsaP384PublicKey: valid.ecdsaP384PublicKey }],
    ['an extra member', { ...valid, extra: 'x' }],
    ['the extra member mlKem1024PublicKey', { ...valid, mlKem1024PublicKey: testKeyBundle(0).publicKeyBundle.mlKem1024PublicKey }],
    ['a suite member', { ...valid, suite: 'CAPSARA-PQ1' } as unknown],
    ['a member that is not a string', { ...valid, mlDsa87PublicKey: 7 }],
    ['an mlDsa87PublicKey one character short', { ...valid, mlDsa87PublicKey: valid.mlDsa87PublicKey.slice(0, -1) }],
    ['an mlDsa87PublicKey with base64 padding', { ...valid, mlDsa87PublicKey: `${valid.mlDsa87PublicKey}=` }],
    ['an ecdsaP384PublicKey that is not a point', { ...valid, ecdsaP384PublicKey: Buffer.alloc(97, 0x04).toString('base64url') }],
    ['an ecdsaP384PublicKey of the wrong length', { ...valid, ecdsaP384PublicKey: valid.ecdsaP384PublicKey.slice(0, -4) }],
    ['an uppercase encryptionKeysHash', { ...valid, encryptionKeysHash: valid.encryptionKeysHash.toUpperCase() }],
    ['an encryptionKeysHash of 63 characters', { ...valid, encryptionKeysHash: valid.encryptionKeysHash.slice(0, -1) }],
    ['an encryptionKeysHash of 65 characters', { ...valid, encryptionKeysHash: `${valid.encryptionKeysHash}0` }],
    ['an encryptionKeysHash with a trailing newline', { ...valid, encryptionKeysHash: `${valid.encryptionKeysHash.slice(0, -1)}\n` }],
    ['an encryptionKeysHash that is a number', { ...valid, encryptionKeysHash: 7 }],
  ])('should refuse %s with INVALID_PUBLIC_KEY', (_label, value) => {
    const error = thrownBy(() => validateCreatorSigningKeys(value));

    expect(error).toBeInstanceOf(SuiteError);
    expect((error as SuiteError).code).toBe('INVALID_PUBLIC_KEY');
    expect((error as SuiteError).message).toBe(SUITE_MESSAGES.INVALID_PUBLIC_KEY);
  });
});

describe('normalizeMimeType', () => {
  it('should lowercase a media type and drop its parameters', () => {
    expect(normalizeMimeType('Text/Plain; charset=UTF-8')).toBe('text/plain');
    expect(normalizeMimeType('APPLICATION/PDF')).toBe('application/pdf');
    expect(normalizeMimeType('text/html;charset=utf-8;boundary=x')).toBe('text/html');
  });

  it('should leave a media type that is already normal unchanged', () => {
    expect(normalizeMimeType('application/pdf')).toBe('application/pdf');
    expect(normalizeMimeType('application/vnd.openxmlformats-officedocument.wordprocessingml.document')).toBe(
      'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
    );
    expect(normalizeMimeType('application/vnd.api+json')).toBe('application/vnd.api+json');
    expect(normalizeMimeType('image/svg+xml')).toBe('image/svg+xml');
  });

  it('should trim spaces and tabs around the type', () => {
    expect(normalizeMimeType('  application/pdf\t')).toBe('application/pdf');
    expect(normalizeMimeType('text/plain ; charset=utf-8')).toBe('text/plain');
    expect(normalizeMimeType('\ttext/plain;')).toBe('text/plain');
  });

  it.each([
    ['an empty string', ''],
    ['only a parameter', '; charset=utf-8'],
    ['a type without a subtype', 'text'],
    ['an empty subtype', 'text/'],
    ['an empty type', '/plain'],
    ['three parts', 'text/plain/extra'],
    ['a space inside', 'text/pl ain'],
    ['a space before the slash', 'text /plain'],
    ['a trailing line break', 'text/plain\n'],
    ['a wildcard', '*/*'],
    ['a non-ASCII letter', 'text/café'],
    ['a leading punctuation character', '.text/plain'],
  ])('should return undefined for %s', (_label, mimetype) => {
    expect(normalizeMimeType(mimetype)).toBeUndefined();
  });

  it('should accept a type and a subtype of up to 127 characters each and refuse a longer one', () => {
    const longest = `${'a'.repeat(127)}/${'b'.repeat(127)}`;

    expect(longest).toHaveLength(255);
    expect(normalizeMimeType(longest)).toBe(longest);
    expect(normalizeMimeType(`${'a'.repeat(128)}/b`)).toBeUndefined();
    expect(normalizeMimeType(`a/${'b'.repeat(128)}`)).toBeUndefined();
  });

  it('should judge the length after the parameters are dropped', () => {
    expect(normalizeMimeType(`text/plain; note=${'x'.repeat(300)}`)).toBe('text/plain');
  });
});

describe('allIvs', () => {
  it('should list file IVs and filename IVs, then the three text IVs, then the keychain entry IVs', () => {
    const ivs = allIvs({
      files: [
        { iv: 'file1', filenameIV: 'name1' },
        { iv: 'file2', filenameIV: 'name2' },
      ],
      structuredIV: 'structured',
      subjectIV: 'subject',
      bodyIV: 'body',
      keychain: { keys: [{ iv: 'entry1' }, { iv: 'entry2' }] },
    });

    expect(ivs).toEqual(['file1', 'name1', 'file2', 'name2', 'structured', 'subject', 'body', 'entry1', 'entry2']);
  });

  it('should leave out text IVs that are missing or empty', () => {
    expect(allIvs({ files: [], subjectIV: 'subject', bodyIV: '', keychain: { keys: [{ iv: 'entry1' }] } })).toEqual(['subject', 'entry1']);
  });

  it('should accept a capsa without a files member', () => {
    expect(allIvs({ keychain: { keys: [{ iv: 'entry1' }] } })).toEqual(['entry1']);
    expect(allIvs({ keychain: { keys: [] } })).toEqual([]);
  });

  it('should keep equal IVs, so that a caller can find the duplicate', () => {
    const ivs = allIvs({
      files: [{ iv: 'same', filenameIV: 'name1' }],
      subjectIV: 'same',
      keychain: { keys: [{ iv: 'same' }] },
    });

    expect(ivs).toEqual(['same', 'name1', 'same', 'same']);
    expect(new Set(ivs).size).toBeLessThan(ivs.length);
  });

  it('should leave out an entry IV that is empty', () => {
    expect(allIvs({ keychain: { keys: [{ iv: '' }, { iv: 'entry2' }] } })).toEqual(['entry2']);
  });
});
