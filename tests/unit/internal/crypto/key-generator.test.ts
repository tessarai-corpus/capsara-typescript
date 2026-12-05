/// <reference types="vitest/globals" />
/**
 * Tests for the CAPSARA-PQ1 key bundle module
 * @module tests/unit/internal/crypto/key-generator.test
 *
 * Tests key bundle generation, the private key bundle text (writer and reader), public key
 * bundle validation and fingerprints.
 */

import {
  generateKeyBundle,
  generateKeyBundleSync,
  calculateKeyFingerprint,
  calculatePrivateKeyFingerprint,
  checkPublicKeyBundle,
  loadPrivateKeyBundle,
  zeroPrivateKeyBundle,
  type GeneratedKeyBundle,
} from '../../../../src/internal/crypto/key-generator.js';
import {
  SUITE_MESSAGES,
  SuiteError,
  fingerprintOf,
  validatePublicBundleText,
  type SuiteCode,
} from '../../../../src/internal/crypto/suite.js';
import type { PublicKeyBundle } from '../../../../src/internal/types.js';
import { OTHER_FINGERPRINT, testKeyBundle } from '../../../fixtures/key-bundles.js';

/** The members of a private key bundle text, in the order the writer gives them. */
const PRIVATE_MEMBER_ORDER = [
  'type',
  'suite',
  'fingerprint',
  'mlKem1024Seed',
  'ecdhP384PrivateKey',
  'mlDsa87Seed',
  'ecdsaP384PrivateKey',
];

const PUBLIC_MEMBERS = ['ecdhP384PublicKey', 'ecdsaP384PublicKey', 'mlDsa87PublicKey', 'mlKem1024PublicKey', 'suite'];

/** The P-384 group order n: the smallest 48-byte value that is not a valid scalar. */
const P384_ORDER_HEX = 'ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973';

// Characters that are invisible in source, built from their code points so each use is readable
/** U+FEFF, the byte order mark: one is allowed at the very start of a bundle text. */
const BOM = String.fromCharCode(0xfeff);
/** U+00A0, no-break space: not JSON whitespace, never trimmed. */
const NBSP = String.fromCharCode(0x00a0);
/** U+2028, line separator: not JSON whitespace, never trimmed. */
const LINE_SEPARATOR = String.fromCharCode(0x2028);
/** U+3000, ideographic space: not JSON whitespace, never trimmed. */
const IDEOGRAPHIC_SPACE = String.fromCharCode(0x3000);

let bundle: GeneratedKeyBundle;
let secondBundle: GeneratedKeyBundle;

beforeAll(async () => {
  [bundle, secondBundle] = await Promise.all([generateKeyBundle(), generateKeyBundle()]);
});

/** Runs `action` and checks that it throws a SuiteError with the code and its one fixed message. */
function expectSuiteError(action: () => unknown, code: SuiteCode): void {
  let thrown: unknown;
  try {
    action();
  } catch (error) {
    thrown = error;
  }
  expect(thrown).toBeInstanceOf(SuiteError);
  const error = thrown as SuiteError;
  expect(error.code).toBe(code);
  expect(error.message).toBe(SUITE_MESSAGES[code]);
}

/** The private key bundle text of `bundle` as a parsed object, for building changed texts. */
function privateMembers(): Record<string, unknown> {
  return JSON.parse(bundle.privateKeyBundle) as Record<string, unknown>;
}

/** A private key bundle text with some members replaced, written in the writer's layout. */
function privateTextWith(changes: Record<string, unknown>): string {
  return `${JSON.stringify({ ...privateMembers(), ...changes }, null, 2)}\n`;
}

/** A private key bundle text without the named member. */
function privateTextWithout(name: string): string {
  const members = privateMembers();
  delete members[name];
  return `${JSON.stringify(members, null, 2)}\n`;
}

/** A private key bundle text with some members replaced and no stated fingerprint. */
function unstatedPrivateTextWith(changes: Record<string, unknown>): string {
  const members = { ...privateMembers(), ...changes };
  delete members['fingerprint'];
  return `${JSON.stringify(members, null, 2)}\n`;
}

/** The public key bundle of `bundle` with some members replaced. */
function publicBundleWith(changes: Record<string, unknown>): Record<string, unknown> {
  return { ...bundle.publicKeyBundle, ...changes };
}

function decoded(text: string): Buffer {
  return Buffer.from(text, 'base64url');
}

describe('generateKeyBundle', () => {
  describe('Return Value Structure', () => {
    it('should return exactly the four members of a generated key bundle', () => {
      expect(Object.keys(bundle).sort()).toEqual(['privateKeyBundle', 'publicKeyBundle', 'publicKeyFingerprint', 'suite']);
    });

    it('should name the suite CAPSARA-PQ1', () => {
      expect(bundle.suite).toBe('CAPSARA-PQ1');
      expect(bundle.publicKeyBundle.suite).toBe('CAPSARA-PQ1');
    });

    it('should return the private key bundle as text and the public key bundle as an object', () => {
      expect(typeof bundle.privateKeyBundle).toBe('string');
      expect(typeof bundle.publicKeyBundle).toBe('object');
      expect(typeof bundle.publicKeyFingerprint).toBe('string');
    });
  });

  describe('Public Key Bundle', () => {
    it('should have exactly the suite and the four public keys', () => {
      expect(Object.keys(bundle.publicKeyBundle).sort()).toEqual(PUBLIC_MEMBERS);
    });

    it('should hold public keys of 1568, 97, 2592 and 97 bytes', () => {
      expect(decoded(bundle.publicKeyBundle.mlKem1024PublicKey).length).toBe(1568);
      expect(decoded(bundle.publicKeyBundle.ecdhP384PublicKey).length).toBe(97);
      expect(decoded(bundle.publicKeyBundle.mlDsa87PublicKey).length).toBe(2592);
      expect(decoded(bundle.publicKeyBundle.ecdsaP384PublicKey).length).toBe(97);
    });

    it('should encode every public key as unpadded base64url', () => {
      const { mlKem1024PublicKey, ecdhP384PublicKey, mlDsa87PublicKey, ecdsaP384PublicKey } = bundle.publicKeyBundle;
      for (const key of [mlKem1024PublicKey, ecdhP384PublicKey, mlDsa87PublicKey, ecdsaP384PublicKey]) {
        expect(key).toMatch(/^[A-Za-z0-9_-]+$/);
        expect(decoded(key).toString('base64url')).toBe(key);
      }
    });

    it('should hold two different P-384 keys, both uncompressed points', () => {
      const ecdh = decoded(bundle.publicKeyBundle.ecdhP384PublicKey);
      const ecdsa = decoded(bundle.publicKeyBundle.ecdsaP384PublicKey);

      expect(ecdh[0]).toBe(0x04);
      expect(ecdsa[0]).toBe(0x04);
      expect(ecdh.equals(ecdsa)).toBe(false);
    });

    it('should pass its own validation', () => {
      expect(() => checkPublicKeyBundle(bundle.publicKeyBundle)).not.toThrow();
    });
  });

  describe('Fingerprint', () => {
    it('should be 64 lowercase hex characters', () => {
      expect(bundle.publicKeyFingerprint).toMatch(/^[a-f0-9]{64}$/);
    });

    it('should equal calculateKeyFingerprint of the public key bundle', () => {
      expect(bundle.publicKeyFingerprint).toBe(calculateKeyFingerprint(bundle.publicKeyBundle));
    });

    it('should equal the fingerprint the private key bundle derives', () => {
      expect(calculatePrivateKeyFingerprint(bundle.privateKeyBundle)).toBe(bundle.publicKeyFingerprint);
    });
  });

  describe('Private Key Bundle Text (writer format)', () => {
    it('should be JSON with the members in the writer order', () => {
      expect(Object.keys(privateMembers())).toEqual(PRIVATE_MEMBER_ORDER);
    });

    it('should use two-space indentation, LF only and one trailing newline', () => {
      const text = bundle.privateKeyBundle;

      expect(text).toBe(`${JSON.stringify(privateMembers(), null, 2)}\n`);
      expect(text.startsWith('{\n  "type": "capsara-private-key-bundle",\n  "suite": "CAPSARA-PQ1",\n  "fingerprint": "')).toBe(true);
      expect(text).not.toContain('\r');
      expect(text).not.toContain('\t');
      expect(text.endsWith('"\n}\n')).toBe(true);
      expect(text.endsWith('\n\n')).toBe(false);
      expect(text.charCodeAt(0)).toBe(0x7b); // "{": no byte order mark
      expect(text.split('\n')).toHaveLength(PRIVATE_MEMBER_ORDER.length + 3);
    });

    it('should state the type, the suite and the fingerprint of the public key bundle', () => {
      const members = privateMembers();

      expect(members['type']).toBe('capsara-private-key-bundle');
      expect(members['suite']).toBe('CAPSARA-PQ1');
      expect(members['fingerprint']).toBe(bundle.publicKeyFingerprint);
    });

    it('should hold seeds and scalars of 64, 48, 32 and 48 bytes as unpadded base64url', () => {
      const members = privateMembers();
      const lengths: Array<[string, number]> = [
        ['mlKem1024Seed', 64],
        ['ecdhP384PrivateKey', 48],
        ['mlDsa87Seed', 32],
        ['ecdsaP384PrivateKey', 48],
      ];

      for (const [name, length] of lengths) {
        const value = members[name] as string;
        expect(value, name).toMatch(/^[A-Za-z0-9_-]+$/);
        expect(decoded(value).length, name).toBe(length);
        expect(decoded(value).toString('base64url'), name).toBe(value);
      }
    });

    it('should hold two different P-384 scalars', () => {
      const members = privateMembers();
      expect(members['ecdhP384PrivateKey']).not.toBe(members['ecdsaP384PrivateKey']);
    });
  });

  describe('Uniqueness', () => {
    it('should generate a different bundle on each call', () => {
      expect(bundle.publicKeyFingerprint).not.toBe(secondBundle.publicKeyFingerprint);
      expect(bundle.privateKeyBundle).not.toBe(secondBundle.privateKeyBundle);
      expect(bundle.publicKeyBundle).not.toEqual(secondBundle.publicKeyBundle);
    });

    it('should share no key between two bundles', () => {
      for (const name of ['mlKem1024PublicKey', 'ecdhP384PublicKey', 'mlDsa87PublicKey', 'ecdsaP384PublicKey'] as const) {
        expect(bundle.publicKeyBundle[name], name).not.toBe(secondBundle.publicKeyBundle[name]);
      }
    });
  });

  describe('Async Behavior', () => {
    it('should return a Promise that resolves to a key bundle', async () => {
      const result = generateKeyBundle();
      expect(result).toBeInstanceOf(Promise);

      const resolved = await result;
      expect(resolved.suite).toBe('CAPSARA-PQ1');
      expect(resolved.publicKeyFingerprint).toBe(calculateKeyFingerprint(resolved.publicKeyBundle));
    });
  });
});

describe('generateKeyBundleSync', () => {
  it('should return a key bundle of the same shape as generateKeyBundle', () => {
    const sync = generateKeyBundleSync();

    expect(Object.keys(sync).sort()).toEqual(Object.keys(bundle).sort());
    expect(sync.suite).toBe('CAPSARA-PQ1');
    expect(Object.keys(sync.publicKeyBundle).sort()).toEqual(PUBLIC_MEMBERS);
    expect(Object.keys(JSON.parse(sync.privateKeyBundle) as Record<string, unknown>)).toEqual(PRIVATE_MEMBER_ORDER);
  });

  it('should return a fingerprint that both halves of the bundle derive', () => {
    const sync = generateKeyBundleSync();

    expect(sync.publicKeyFingerprint).toMatch(/^[a-f0-9]{64}$/);
    expect(calculateKeyFingerprint(sync.publicKeyBundle)).toBe(sync.publicKeyFingerprint);
    expect(calculatePrivateKeyFingerprint(sync.privateKeyBundle)).toBe(sync.publicKeyFingerprint);
  });

  it('should generate a different bundle on each call', () => {
    expect(generateKeyBundleSync().publicKeyFingerprint).not.toBe(generateKeyBundleSync().publicKeyFingerprint);
  });
});

describe('loadPrivateKeyBundle', () => {
  describe('Round Trip', () => {
    it('should derive the public key bundle and the fingerprint that were generated with it', () => {
      const loaded = loadPrivateKeyBundle(bundle.privateKeyBundle);

      expect(loaded.fingerprint).toBe(bundle.publicKeyFingerprint);
      expect(loaded.publicKeys.mlKem.toString('base64url')).toBe(bundle.publicKeyBundle.mlKem1024PublicKey);
      expect(loaded.publicKeys.ecdh.toString('base64url')).toBe(bundle.publicKeyBundle.ecdhP384PublicKey);
      expect(loaded.publicKeys.mlDsa.toString('base64url')).toBe(bundle.publicKeyBundle.mlDsa87PublicKey);
      expect(loaded.publicKeys.ecdsa.toString('base64url')).toBe(bundle.publicKeyBundle.ecdsaP384PublicKey);
    });

    it('should hold only keys, publicKeys and fingerprint: no copy of the text it was loaded from', () => {
      const loaded = loadPrivateKeyBundle(bundle.privateKeyBundle);

      expect(Object.keys(loaded).sort()).toEqual(['fingerprint', 'keys', 'publicKeys']);
      expect(loaded).not.toHaveProperty('text');
      expect(Object.keys(loaded.keys).sort()).toEqual(['ecdhScalar', 'ecdsaScalar', 'mlDsaSeed', 'mlKemSeed']);
      expect(Object.keys(loaded.publicKeys).sort()).toEqual(['ecdh', 'ecdsa', 'mlDsa', 'mlKem']);
      // No member, at any depth, is a string that equals or contains the text or one of its secrets
      const secrets = ['mlKem1024Seed', 'ecdhP384PrivateKey', 'mlDsa87Seed', 'ecdsaP384PrivateKey'].map(
        (name) => privateMembers()[name] as string
      );
      const members: unknown[] = [loaded.fingerprint, ...Object.values(loaded.keys), ...Object.values(loaded.publicKeys)];
      const strings = members.filter((value): value is string => typeof value === 'string');
      expect(strings).toEqual([bundle.publicKeyFingerprint]);
      for (const value of strings) {
        expect(value).not.toContain(bundle.privateKeyBundle);
        for (const secret of secrets) expect(value).not.toContain(secret);
      }
      const buffers: unknown[] = [...Object.values(loaded.keys), ...Object.values(loaded.publicKeys)];
      expect(buffers).toHaveLength(8);
      for (const value of buffers) {
        expect(Buffer.isBuffer(value)).toBe(true);
        expect((value as Buffer).includes(Buffer.from(bundle.privateKeyBundle, 'utf-8'))).toBe(false);
      }
    });

    it('zeroPrivateKeyBundle should overwrite every seed and scalar and leave the public keys', () => {
      const loaded = loadPrivateKeyBundle(bundle.privateKeyBundle);
      const { mlKemSeed, ecdhScalar, mlDsaSeed, ecdsaScalar } = loaded.keys;
      expect(mlKemSeed.equals(Buffer.alloc(64))).toBe(false);

      zeroPrivateKeyBundle(loaded);

      expect(mlKemSeed.equals(Buffer.alloc(64))).toBe(true);
      expect(ecdhScalar.equals(Buffer.alloc(48))).toBe(true);
      expect(mlDsaSeed.equals(Buffer.alloc(32))).toBe(true);
      expect(ecdsaScalar.equals(Buffer.alloc(48))).toBe(true);
      expect(loaded.publicKeys.mlKem.toString('base64url')).toBe(bundle.publicKeyBundle.mlKem1024PublicKey);
      expect(loaded.fingerprint).toBe(bundle.publicKeyFingerprint);
      // Another load of the same text is not affected
      expect(loadPrivateKeyBundle(bundle.privateKeyBundle).keys.mlKemSeed.toString('base64url')).toBe(privateMembers()['mlKem1024Seed']);
    });

    it('should return the four raw private values the text states', () => {
      const loaded = loadPrivateKeyBundle(bundle.privateKeyBundle);
      const members = privateMembers();

      expect(loaded.keys.mlKemSeed.toString('base64url')).toBe(members['mlKem1024Seed']);
      expect(loaded.keys.ecdhScalar.toString('base64url')).toBe(members['ecdhP384PrivateKey']);
      expect(loaded.keys.mlDsaSeed.toString('base64url')).toBe(members['mlDsa87Seed']);
      expect(loaded.keys.ecdsaScalar.toString('base64url')).toBe(members['ecdsaP384PrivateKey']);
    });

    it('should load two bundles to different keys', () => {
      expect(loadPrivateKeyBundle(secondBundle.privateKeyBundle).fingerprint).toBe(secondBundle.publicKeyFingerprint);
      expect(loadPrivateKeyBundle(secondBundle.privateKeyBundle).fingerprint).not.toBe(bundle.publicKeyFingerprint);
    });
  });

  describe('Accepted Variations', () => {
    it('should accept a leading byte order mark', () => {
      const text = `${BOM}${bundle.privateKeyBundle}`;
      expect(text.charCodeAt(0)).toBe(0xfeff);
      const loaded = loadPrivateKeyBundle(text);
      const plain = loadPrivateKeyBundle(bundle.privateKeyBundle);

      // The same keys as the text without the mark, and nothing that keeps the text
      expect(loaded.fingerprint).toBe(bundle.publicKeyFingerprint);
      expect(loaded.keys.mlKemSeed.equals(plain.keys.mlKemSeed)).toBe(true);
      expect(loaded.publicKeys.ecdsa.equals(plain.publicKeys.ecdsa)).toBe(true);
      expect(Object.keys(loaded).sort()).toEqual(['fingerprint', 'keys', 'publicKeys']);
    });

    it('should accept surrounding whitespace', () => {
      expect(loadPrivateKeyBundle(`  \r\n\t${bundle.privateKeyBundle}\n\n  `).fingerprint).toBe(bundle.publicKeyFingerprint);
    });

    it('should accept a byte order mark followed by whitespace', () => {
      expect(loadPrivateKeyBundle(`${BOM} \n${bundle.privateKeyBundle}`).fingerprint).toBe(bundle.publicKeyFingerprint);
    });

    it('should accept a bundle without the fingerprint member', () => {
      const loaded = loadPrivateKeyBundle(privateTextWithout('fingerprint'));

      expect(loaded.fingerprint).toBe(bundle.publicKeyFingerprint);
    });

    it('should accept another layout of the same JSON (compact, CRLF, other member order)', () => {
      const members = privateMembers();
      const reversed = Object.fromEntries(Object.entries(members).reverse());

      expect(loadPrivateKeyBundle(JSON.stringify(members)).fingerprint).toBe(bundle.publicKeyFingerprint);
      expect(loadPrivateKeyBundle(bundle.privateKeyBundle.replace(/\n/g, '\r\n')).fingerprint).toBe(bundle.publicKeyFingerprint);
      expect(loadPrivateKeyBundle(JSON.stringify(reversed)).fingerprint).toBe(bundle.publicKeyFingerprint);
    });
  });

  describe('Text Trimming (one optional leading U+FEFF, then space, tab, LF and CR only)', () => {
    it.each<[string, (text: string) => string]>([
      ['leading and trailing CR LF, tab and space', (text) => `\r\n\t ${text} \t\r\n`],
      ['one leading U+FEFF', (text) => `${BOM}${text}`],
      ['one leading U+FEFF and then CR LF, tab and space', (text) => `${BOM}\r\n\t ${text}\r\n\t `],
    ])('should load a text with %s', (_label, wrap) => {
      for (const text of [bundle.privateKeyBundle, JSON.stringify(privateMembers())]) {
        const loaded = loadPrivateKeyBundle(wrap(text));

        expect(loaded.fingerprint).toBe(bundle.publicKeyFingerprint);
        expect(loaded.keys.mlDsaSeed.toString('base64url')).toBe(privateMembers()['mlDsa87Seed']);
      }
    });

    it.each<[string, (text: string) => string]>([
      ['a trailing U+00A0', (text) => `${text}${NBSP}`],
      ['a trailing U+2028', (text) => `${text}${LINE_SEPARATOR}`],
      ['a trailing U+3000', (text) => `${text}${IDEOGRAPHIC_SPACE}`],
      ['two leading U+FEFF', (text) => `${BOM}${BOM}${text}`],
      ['a leading U+00A0', (text) => `${NBSP}${text}`],
      ['a trailing U+FEFF', (text) => `${text}${BOM}`],
      ['a U+FEFF after leading whitespace', (text) => ` ${BOM}${text}`],
      ['a trailing vertical tab', (text) => `${text}\v`],
      ['a trailing form feed', (text) => `${text}\f`],
    ])('should refuse a text with %s', (_label, wrap) => {
      // The writer's text ends in LF; the compact text ends in "}": both are refused
      for (const text of [bundle.privateKeyBundle, JSON.stringify(privateMembers())]) {
        // The control: the same text without the addition loads
        expect(loadPrivateKeyBundle(text).fingerprint).toBe(bundle.publicKeyFingerprint);
        expectSuiteError(() => loadPrivateKeyBundle(wrap(text)), 'INVALID_PRIVATE_KEY');
        expectSuiteError(() => calculatePrivateKeyFingerprint(wrap(text)), 'INVALID_PRIVATE_KEY');
      }
    });
  });

  describe('INVALID_PRIVATE_KEY', () => {
    it.each([
      ['an empty string', ''],
      ['plain text', 'not a private key bundle'],
      ['truncated JSON', '{"type":"capsara-private-key-bundle",'],
    ])('should refuse text that is not JSON: %s', (_label, text) => {
      expectSuiteError(() => loadPrivateKeyBundle(text), 'INVALID_PRIVATE_KEY');
    });

    it.each([
      ['a JSON array', '[]'],
      ['a JSON string', '"capsara-private-key-bundle"'],
      ['JSON null', 'null'],
      ['an empty object', '{}'],
    ])('should refuse JSON that is not a private key bundle: %s', (_label, text) => {
      expectSuiteError(() => loadPrivateKeyBundle(text), 'INVALID_PRIVATE_KEY');
    });

    it.each([
      ['undefined', undefined],
      ['null', null],
      ['a number', 42],
      ['a Buffer of the text', Buffer.from('{}')],
    ])('should refuse a value that is not text: %s', (_label, value) => {
      expectSuiteError(() => loadPrivateKeyBundle(value), 'INVALID_PRIVATE_KEY');
    });

    it('should refuse the parsed object in place of the text', () => {
      expectSuiteError(() => loadPrivateKeyBundle(privateMembers()), 'INVALID_PRIVATE_KEY');
    });

    it('should refuse a public key bundle given as the private one', () => {
      expectSuiteError(() => loadPrivateKeyBundle(JSON.stringify(bundle.publicKeyBundle)), 'INVALID_PRIVATE_KEY');
    });

    it('should refuse an extra member', () => {
      expectSuiteError(() => loadPrivateKeyBundle(privateTextWith({ comment: 'backup copy' })), 'INVALID_PRIVATE_KEY');
    });

    it.each(['type', 'suite', 'mlKem1024Seed', 'ecdhP384PrivateKey', 'mlDsa87Seed', 'ecdsaP384PrivateKey'])(
      'should refuse a bundle without %s',
      (name) => {
        expectSuiteError(() => loadPrivateKeyBundle(privateTextWithout(name)), 'INVALID_PRIVATE_KEY');
      }
    );

    it('should refuse a wrong type', () => {
      expectSuiteError(() => loadPrivateKeyBundle(privateTextWith({ type: 'capsara-public-key-bundle' })), 'INVALID_PRIVATE_KEY');
      expectSuiteError(() => loadPrivateKeyBundle(privateTextWith({ type: 1 })), 'INVALID_PRIVATE_KEY');
    });

    it('should refuse a wrong suite', () => {
      expectSuiteError(() => loadPrivateKeyBundle(privateTextWith({ suite: 'CAPSARA-PQ2' })), 'INVALID_PRIVATE_KEY');
      expectSuiteError(() => loadPrivateKeyBundle(privateTextWith({ suite: 'capsara-pq1' })), 'INVALID_PRIVATE_KEY');
    });

    it('should refuse a stated fingerprint that is not the one the keys derive', () => {
      expectSuiteError(() => loadPrivateKeyBundle(privateTextWith({ fingerprint: OTHER_FINGERPRINT })), 'INVALID_PRIVATE_KEY');
      expectSuiteError(
        () => loadPrivateKeyBundle(privateTextWith({ fingerprint: secondBundle.publicKeyFingerprint })),
        'INVALID_PRIVATE_KEY'
      );
    });

    it('should refuse a stated fingerprint that is not 64 lowercase hex characters', () => {
      expectSuiteError(
        () => loadPrivateKeyBundle(privateTextWith({ fingerprint: bundle.publicKeyFingerprint.toUpperCase() })),
        'INVALID_PRIVATE_KEY'
      );
      expectSuiteError(() => loadPrivateKeyBundle(privateTextWith({ fingerprint: '' })), 'INVALID_PRIVATE_KEY');
      expectSuiteError(() => loadPrivateKeyBundle(privateTextWith({ fingerprint: null })), 'INVALID_PRIVATE_KEY');
    });

    it('should refuse a duplicate member name in the text', () => {
      // JSON.parse alone would keep one of the two and load the bundle
      const duplicated = bundle.privateKeyBundle.replace('{\n', '{\n  "suite": "CAPSARA-PQ1",\n');
      expect(JSON.parse(duplicated)).toEqual(privateMembers());

      expectSuiteError(() => loadPrivateKeyBundle(duplicated), 'INVALID_PRIVATE_KEY');
    });

    it('should refuse a duplicate member name written with an escape', () => {
      const duplicated = bundle.privateKeyBundle.replace('{\n', '{\n  "\\u0074ype": "capsara-private-key-bundle",\n');
      expect(JSON.parse(duplicated)).toEqual(privateMembers());

      expectSuiteError(() => loadPrivateKeyBundle(duplicated), 'INVALID_PRIVATE_KEY');
    });

    it('should refuse a zero scalar', () => {
      const zero = Buffer.alloc(48).toString('base64url');

      expectSuiteError(() => loadPrivateKeyBundle(unstatedPrivateTextWith({ ecdhP384PrivateKey: zero })), 'INVALID_PRIVATE_KEY');
      expectSuiteError(() => loadPrivateKeyBundle(unstatedPrivateTextWith({ ecdsaP384PrivateKey: zero })), 'INVALID_PRIVATE_KEY');
      expectSuiteError(() => loadPrivateKeyBundle(privateTextWith({ ecdhP384PrivateKey: zero })), 'INVALID_PRIVATE_KEY');
    });

    it('should refuse a scalar that is not less than the group order', () => {
      const order = Buffer.from(P384_ORDER_HEX, 'hex').toString('base64url');
      const allOnes = Buffer.alloc(48, 0xff).toString('base64url');

      expectSuiteError(() => loadPrivateKeyBundle(unstatedPrivateTextWith({ ecdhP384PrivateKey: order })), 'INVALID_PRIVATE_KEY');
      expectSuiteError(() => loadPrivateKeyBundle(unstatedPrivateTextWith({ ecdsaP384PrivateKey: allOnes })), 'INVALID_PRIVATE_KEY');
    });

    it('should refuse equal ECDH and ECDSA scalars', () => {
      const members = privateMembers();

      // Each scalar is valid on its own; no fingerprint is stated, so only their equality is at fault
      expectSuiteError(
        () => loadPrivateKeyBundle(unstatedPrivateTextWith({ ecdsaP384PrivateKey: members['ecdhP384PrivateKey'] })),
        'INVALID_PRIVATE_KEY'
      );
      expectSuiteError(
        () => loadPrivateKeyBundle(unstatedPrivateTextWith({ ecdhP384PrivateKey: members['ecdsaP384PrivateKey'] })),
        'INVALID_PRIVATE_KEY'
      );
    });

    it('should load other valid scalars when no fingerprint is stated', () => {
      // The control for the scalar refusals above: the same change with a valid value loads
      const other = JSON.parse(secondBundle.privateKeyBundle) as Record<string, unknown>;
      const loaded = loadPrivateKeyBundle(unstatedPrivateTextWith({ ecdhP384PrivateKey: other['ecdhP384PrivateKey'] }));

      expect(loaded.fingerprint).not.toBe(bundle.publicKeyFingerprint);
      expect(loaded.publicKeys.ecdh.toString('base64url')).toBe(secondBundle.publicKeyBundle.ecdhP384PublicKey);
    });

    it('should refuse a seed or scalar of the wrong length', () => {
      const short = (name: string): string => decoded(privateMembers()[name] as string).subarray(1).toString('base64url');

      for (const name of ['mlKem1024Seed', 'ecdhP384PrivateKey', 'mlDsa87Seed', 'ecdsaP384PrivateKey']) {
        expectSuiteError(() => loadPrivateKeyBundle(privateTextWith({ [name]: short(name) })), 'INVALID_PRIVATE_KEY');
      }
    });

    it('should refuse a seed in padded or standard base64', () => {
      const seed = decoded(privateMembers()['mlDsa87Seed'] as string);

      // 32 bytes encode with one padding character in standard base64
      expect(seed.toString('base64').endsWith('=')).toBe(true);
      expectSuiteError(() => loadPrivateKeyBundle(privateTextWith({ mlDsa87Seed: seed.toString('base64') })), 'INVALID_PRIVATE_KEY');
      expectSuiteError(() => loadPrivateKeyBundle(privateTextWith({ mlDsa87Seed: seed.toString('hex') })), 'INVALID_PRIVATE_KEY');
    });

    it('should refuse a seed that is not a string', () => {
      expectSuiteError(() => loadPrivateKeyBundle(privateTextWith({ mlKem1024Seed: 12345 })), 'INVALID_PRIVATE_KEY');
      expectSuiteError(() => loadPrivateKeyBundle(privateTextWith({ mlKem1024Seed: null })), 'INVALID_PRIVATE_KEY');
    });
  });
});

describe('calculatePrivateKeyFingerprint', () => {
  it('should give a private key bundle the fingerprint of its public key bundle', () => {
    expect(calculatePrivateKeyFingerprint(bundle.privateKeyBundle)).toBe(calculateKeyFingerprint(bundle.publicKeyBundle));
    expect(calculatePrivateKeyFingerprint(secondBundle.privateKeyBundle)).toBe(secondBundle.publicKeyFingerprint);
  });

  it('should derive the fingerprint when the text does not state one', () => {
    expect(calculatePrivateKeyFingerprint(privateTextWithout('fingerprint'))).toBe(bundle.publicKeyFingerprint);
  });

  it('should refuse anything that is not a private key bundle text', () => {
    expectSuiteError(() => calculatePrivateKeyFingerprint('not a private key bundle'), 'INVALID_PRIVATE_KEY');
    expectSuiteError(() => calculatePrivateKeyFingerprint(JSON.stringify(bundle.publicKeyBundle)), 'INVALID_PRIVATE_KEY');
  });
});

describe('calculateKeyFingerprint', () => {
  it('should return 64 lowercase hex characters', () => {
    expect(calculateKeyFingerprint(bundle.publicKeyBundle)).toMatch(/^[a-f0-9]{64}$/);
  });

  it('should return the same fingerprint for the same bundle', () => {
    expect(calculateKeyFingerprint(bundle.publicKeyBundle)).toBe(calculateKeyFingerprint(bundle.publicKeyBundle));
  });

  it('should return different fingerprints for different bundles', () => {
    expect(calculateKeyFingerprint(bundle.publicKeyBundle)).not.toBe(calculateKeyFingerprint(secondBundle.publicKeyBundle));
  });

  it('should not depend on the order of the bundle members', () => {
    const reordered = Object.fromEntries(Object.entries(bundle.publicKeyBundle).reverse());

    expect(calculateKeyFingerprint(reordered)).toBe(bundle.publicKeyFingerprint);
  });

  it('should change when any one key of the bundle is replaced', () => {
    for (const name of ['mlKem1024PublicKey', 'ecdhP384PublicKey', 'mlDsa87PublicKey', 'ecdsaP384PublicKey'] as const) {
      const mixed: PublicKeyBundle = { ...bundle.publicKeyBundle, [name]: secondBundle.publicKeyBundle[name] };
      expect(calculateKeyFingerprint(mixed), name).not.toBe(bundle.publicKeyFingerprint);
    }
  });

  it('should refuse an invalid bundle with INVALID_PUBLIC_KEY', () => {
    expectSuiteError(() => calculateKeyFingerprint('hello'), 'INVALID_PUBLIC_KEY');
    expectSuiteError(() => calculateKeyFingerprint(publicBundleWith({ suite: 'RSA-4096' })), 'INVALID_PUBLIC_KEY');
  });
});

describe('validatePublicBundleText', () => {
  const publicText = JSON.stringify(testKeyBundle(0).publicKeyBundle);
  const fingerprint = testKeyBundle(0).publicKeyFingerprint;

  it('should validate the JSON text of a public key bundle', () => {
    const keys = validatePublicBundleText(publicText);

    expect(fingerprintOf(keys)).toBe(fingerprint);
    expect(keys.mlKem.toString('base64url')).toBe(testKeyBundle(0).publicKeyBundle.mlKem1024PublicKey);
  });

  it.each<[string, (text: string) => string]>([
    ['leading and trailing CR LF, tab and space', (text) => `\r\n\t ${text} \t\r\n`],
    ['one leading U+FEFF', (text) => `${BOM}${text}`],
    ['one leading U+FEFF and then CR LF, tab and space', (text) => `${BOM}\r\n\t ${text}\r\n\t `],
  ])('should accept a text with %s', (_label, wrap) => {
    expect(fingerprintOf(validatePublicBundleText(wrap(publicText)))).toBe(fingerprint);
  });

  it.each<[string, (text: string) => string]>([
    ['a trailing U+00A0', (text) => `${text}${NBSP}`],
    ['a trailing U+2028', (text) => `${text}${LINE_SEPARATOR}`],
    ['a trailing U+3000', (text) => `${text}${IDEOGRAPHIC_SPACE}`],
    ['two leading U+FEFF', (text) => `${BOM}${BOM}${text}`],
    ['a leading U+00A0', (text) => `${NBSP}${text}`],
    ['a trailing U+FEFF', (text) => `${text}${BOM}`],
    ['a U+FEFF after leading whitespace', (text) => ` ${BOM}${text}`],
    ['a trailing vertical tab', (text) => `${text}\v`],
    ['a trailing form feed', (text) => `${text}\f`],
  ])('should refuse a text with %s as INVALID_PUBLIC_KEY', (_label, wrap) => {
    expectSuiteError(() => validatePublicBundleText(wrap(publicText)), 'INVALID_PUBLIC_KEY');
    // Also when the text ends in a line feed before the addition
    expectSuiteError(() => validatePublicBundleText(wrap(`${publicText}\n`)), 'INVALID_PUBLIC_KEY');
  });

  it('should refuse text that is not JSON, and a duplicate member name, as INVALID_PUBLIC_KEY', () => {
    expectSuiteError(() => validatePublicBundleText('not a public key bundle'), 'INVALID_PUBLIC_KEY');
    expectSuiteError(() => validatePublicBundleText(''), 'INVALID_PUBLIC_KEY');
    const duplicated = publicText.replace('{', '{"suite":"CAPSARA-PQ1",');
    expect(JSON.parse(duplicated)).toEqual(testKeyBundle(0).publicKeyBundle);
    expectSuiteError(() => validatePublicBundleText(duplicated), 'INVALID_PUBLIC_KEY');
  });
});

describe('checkPublicKeyBundle', () => {
  describe('A Valid Bundle', () => {
    it('should return the four decoded keys and the computed fingerprint', () => {
      const checked = checkPublicKeyBundle(bundle.publicKeyBundle);

      expect(checked.fingerprint).toBe(bundle.publicKeyFingerprint);
      expect(checked.keys.mlKem.length).toBe(1568);
      expect(checked.keys.ecdh.length).toBe(97);
      expect(checked.keys.mlDsa.length).toBe(2592);
      expect(checked.keys.ecdsa.length).toBe(97);
      expect(checked.keys.mlKem.toString('base64url')).toBe(bundle.publicKeyBundle.mlKem1024PublicKey);
    });

    it('should accept the right stated fingerprint', () => {
      expect(checkPublicKeyBundle(bundle.publicKeyBundle, bundle.publicKeyFingerprint).fingerprint).toBe(bundle.publicKeyFingerprint);
    });

    it('should accept a bundle that went through JSON', () => {
      const copy: unknown = JSON.parse(JSON.stringify(bundle.publicKeyBundle));

      expect(checkPublicKeyBundle(copy, bundle.publicKeyFingerprint).fingerprint).toBe(bundle.publicKeyFingerprint);
    });
  });

  describe('INVALID_PUBLIC_KEY', () => {
    it('should refuse a string, even the JSON text of a valid bundle', () => {
      expectSuiteError(() => checkPublicKeyBundle('hello'), 'INVALID_PUBLIC_KEY');
      expectSuiteError(() => checkPublicKeyBundle(JSON.stringify(bundle.publicKeyBundle)), 'INVALID_PUBLIC_KEY');
    });

    it.each([
      ['undefined', undefined],
      ['null', null],
      ['a number', 7],
      ['an array', []],
      ['an empty object', {}],
    ])('should refuse %s', (_label, value) => {
      expectSuiteError(() => checkPublicKeyBundle(value), 'INVALID_PUBLIC_KEY');
    });

    it.each(['suite', 'mlKem1024PublicKey', 'ecdhP384PublicKey', 'mlDsa87PublicKey', 'ecdsaP384PublicKey'])(
      'should refuse a bundle without %s',
      (name) => {
        const incomplete = publicBundleWith({});
        delete incomplete[name];

        expectSuiteError(() => checkPublicKeyBundle(incomplete), 'INVALID_PUBLIC_KEY');
      }
    );

    it('should refuse an extra member', () => {
      expectSuiteError(() => checkPublicKeyBundle(publicBundleWith({ fingerprint: bundle.publicKeyFingerprint })), 'INVALID_PUBLIC_KEY');
      expectSuiteError(() => checkPublicKeyBundle(publicBundleWith({ extra: undefined })), 'INVALID_PUBLIC_KEY');
    });

    it('should refuse a wrong suite', () => {
      expectSuiteError(() => checkPublicKeyBundle(publicBundleWith({ suite: 'CAPSARA-PQ2' })), 'INVALID_PUBLIC_KEY');
      expectSuiteError(() => checkPublicKeyBundle(publicBundleWith({ suite: 'capsara-pq1' })), 'INVALID_PUBLIC_KEY');
      expectSuiteError(() => checkPublicKeyBundle(publicBundleWith({ suite: 1 })), 'INVALID_PUBLIC_KEY');
    });

    it.each(['mlKem1024PublicKey', 'ecdhP384PublicKey', 'mlDsa87PublicKey', 'ecdsaP384PublicKey'] as const)(
      'should refuse %s of the wrong length',
      (name) => {
        const key = decoded(bundle.publicKeyBundle[name]);
        const shorter = key.subarray(0, key.length - 1).toString('base64url');
        const longer = Buffer.concat([key, Buffer.alloc(1)]).toString('base64url');

        expectSuiteError(() => checkPublicKeyBundle(publicBundleWith({ [name]: shorter })), 'INVALID_PUBLIC_KEY');
        expectSuiteError(() => checkPublicKeyBundle(publicBundleWith({ [name]: longer })), 'INVALID_PUBLIC_KEY');
        expectSuiteError(() => checkPublicKeyBundle(publicBundleWith({ [name]: '' })), 'INVALID_PUBLIC_KEY');
      }
    );

    it('should refuse a key that is not a string', () => {
      expectSuiteError(() => checkPublicKeyBundle(publicBundleWith({ mlDsa87PublicKey: null })), 'INVALID_PUBLIC_KEY');
      expectSuiteError(
        () => checkPublicKeyBundle(publicBundleWith({ mlDsa87PublicKey: decoded(bundle.publicKeyBundle.mlDsa87PublicKey) })),
        'INVALID_PUBLIC_KEY'
      );
    });

    it('should refuse base64 with padding', () => {
      const ecdh = decoded(bundle.publicKeyBundle.ecdhP384PublicKey);

      // 97 bytes encode with two padding characters
      expectSuiteError(
        () => checkPublicKeyBundle(publicBundleWith({ ecdhP384PublicKey: `${bundle.publicKeyBundle.ecdhP384PublicKey}==` })),
        'INVALID_PUBLIC_KEY'
      );
      expect(ecdh.toString('base64').endsWith('==')).toBe(true);
      expectSuiteError(() => checkPublicKeyBundle(publicBundleWith({ ecdhP384PublicKey: ecdh.toString('base64') })), 'INVALID_PUBLIC_KEY');
    });

    it('should refuse a key with whitespace around its base64url text', () => {
      expectSuiteError(
        () => checkPublicKeyBundle(publicBundleWith({ ecdsaP384PublicKey: `${bundle.publicKeyBundle.ecdsaP384PublicKey}\n` })),
        'INVALID_PUBLIC_KEY'
      );
    });

    it('should refuse the ECDH key copied into ecdsaP384PublicKey', () => {
      expectSuiteError(
        () => checkPublicKeyBundle(publicBundleWith({ ecdsaP384PublicKey: bundle.publicKeyBundle.ecdhP384PublicKey })),
        'INVALID_PUBLIC_KEY'
      );
    });

    it('should refuse a P-384 key that is not an uncompressed point', () => {
      const point = decoded(bundle.publicKeyBundle.ecdhP384PublicKey);
      const wrongPrefix = Buffer.from(point);
      wrongPrefix[0] = 0x02;

      expectSuiteError(
        () => checkPublicKeyBundle(publicBundleWith({ ecdhP384PublicKey: wrongPrefix.toString('base64url') })),
        'INVALID_PUBLIC_KEY'
      );
      expectSuiteError(
        () => checkPublicKeyBundle(publicBundleWith({ ecdsaP384PublicKey: wrongPrefix.toString('base64url') })),
        'INVALID_PUBLIC_KEY'
      );
    });

    it('should refuse a P-384 key that is not a point on the curve', () => {
      const offCurve = decoded(bundle.publicKeyBundle.ecdsaP384PublicKey);
      offCurve[96] = offCurve[96]! ^ 0x01;
      const coordinatesTooLarge = Buffer.concat([Buffer.from([0x04]), Buffer.alloc(96, 0xff)]);

      expectSuiteError(
        () => checkPublicKeyBundle(publicBundleWith({ ecdsaP384PublicKey: offCurve.toString('base64url') })),
        'INVALID_PUBLIC_KEY'
      );
      expectSuiteError(
        () => checkPublicKeyBundle(publicBundleWith({ ecdhP384PublicKey: coordinatesTooLarge.toString('base64url') })),
        'INVALID_PUBLIC_KEY'
      );
    });

    it('should refuse the private key bundle given as the public one', () => {
      expectSuiteError(() => checkPublicKeyBundle(privateMembers()), 'INVALID_PUBLIC_KEY');
      expectSuiteError(() => checkPublicKeyBundle(bundle.privateKeyBundle), 'INVALID_PUBLIC_KEY');
    });

    it('should report an invalid bundle before a wrong stated fingerprint', () => {
      expectSuiteError(() => checkPublicKeyBundle(publicBundleWith({ suite: 'CAPSARA-PQ2' }), OTHER_FINGERPRINT), 'INVALID_PUBLIC_KEY');
    });
  });

  describe('FINGERPRINT_MISMATCH', () => {
    it('should refuse a stated fingerprint that no bundle has', () => {
      expectSuiteError(() => checkPublicKeyBundle(bundle.publicKeyBundle, OTHER_FINGERPRINT), 'FINGERPRINT_MISMATCH');
    });

    it('should refuse the fingerprint of another bundle', () => {
      expectSuiteError(() => checkPublicKeyBundle(bundle.publicKeyBundle, secondBundle.publicKeyFingerprint), 'FINGERPRINT_MISMATCH');
    });

    it('should refuse the right fingerprint in another form', () => {
      expectSuiteError(
        () => checkPublicKeyBundle(bundle.publicKeyBundle, bundle.publicKeyFingerprint.toUpperCase()),
        'FINGERPRINT_MISMATCH'
      );
      expectSuiteError(() => checkPublicKeyBundle(bundle.publicKeyBundle, ''), 'FINGERPRINT_MISMATCH');
    });
  });
});
