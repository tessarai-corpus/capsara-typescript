/**
 * Tests for capsa-service.ts - Capsa CRUD operations
 * @file tests/unit/internal/services/capsa-service.test.ts
 */

import { describe, it, expect, vi, beforeEach, type Mock } from 'vitest';
import type { AxiosInstance } from 'axios';
import type { Capsa, CapsaListResponse, CapsaSummary } from '../../../../src/types/index.js';
import type { DecryptedCapsa } from '../../../../src/internal/decryptor/capsa-decryptor.js';
import { CapsaraCapsaError } from '../../../../src/errors/capsa-error.js';
import { SUITE_MESSAGES, UNPARSED_BODY, VALIDATION_MESSAGES, creatorSigningKeysOf, validatePublicBundle } from '../../../../src/internal/crypto/suite.js';
import { INVALID_CAPSA_ID_MESSAGE } from '../../../../src/internal/utils/capsa-id.js';
import { parityVectors } from '../../../fixtures/parity-vectors.js';
import { buildTestCapsa } from '../../../fixtures/capsas.js';
import { testKeyBundle } from '../../../fixtures/key-bundles.js';

const { mockDecryptCapsa } = vi.hoisted(() => ({
  mockDecryptCapsa: vi.fn(),
}));

// Only decryption is mocked; the service parses the response text with the real parser
vi.mock('../../../../src/internal/decryptor/capsa-decryptor.js', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/internal/decryptor/capsa-decryptor.js')>()),
  decryptCapsa: mockDecryptCapsa,
}));

import { CapsaService } from '../../../../src/internal/services/capsa-service.js';

/** A capsa response body as the transport delivers it: unparsed bytes. */
function bytes(body: unknown): Buffer {
  return Buffer.from(JSON.stringify(body));
}

function createMockAxiosInstance(): AxiosInstance {
  return {
    get: vi.fn(),
    post: vi.fn(),
    delete: vi.fn(),
  } as unknown as AxiosInstance;
}

function createSampleCapsa(overrides?: Partial<Capsa>): Capsa {
  return {
    id: 'capsa_AAAAAAAAAAAAAAAAAAAAAA',
    creator: 'party_creator',
    creatorSigningKeys: creatorSigningKeysOf(validatePublicBundle(testKeyBundle(0).publicKeyBundle)),
    status: 'active',
    createdAt: '2024-01-15T10:30:00Z',
    updatedAt: '2024-01-15T10:30:00Z',
    version: '3.0.0',
    suite: 'CAPSARA-PQ1',
    keyCommitment: 'c'.repeat(64),
    keychain: {
      keys: [
        {
          party: 'party_recipient',
          encryptedKey: 'encrypted-master-key-for-recipient',
          kemCiphertext: 'kem-ciphertext-for-recipient',
          iv: 'iv',
          salt: 'salt',
          fingerprint: 'fp',
          permissions: ['read'],
        },
      ],
      digests: ['d'.repeat(64)],
    },
    files: [],
    signatures: [
      { algorithm: 'ML-DSA-87', signature: 's1' },
      { algorithm: 'ECDSA-P384-SHA384', signature: 's2' },
    ],
    accessControl: { expiresAt: '2025-01-15T10:30:00Z' },
    totalSize: 0,
    ...overrides,
  };
}

function summary(id: string): CapsaSummary {
  return { id, createdAt: '2024-01-15T10:30:00Z', creator: 'party_creator', status: 'active' };
}

function apiError(status: number, code: string, message: string, details?: unknown) {
  return { response: { status, data: { error: { code, message, ...(details !== undefined && { details }) } } } };
}

/** The decryptor is mocked in most tests, so any private key bundle text will do. */
const PRIVATE_KEY = testKeyBundle(1).privateKeyBundle;

describe('CapsaService', () => {
  let mockAxios: AxiosInstance;
  let service: CapsaService;

  beforeEach(() => {
    vi.clearAllMocks();
    mockAxios = createMockAxiosInstance();
    service = new CapsaService({ axiosInstance: mockAxios });
  });

  describe('getCapsa', () => {
    it('should fetch capsa by ID', async () => {
      const capsa = createSampleCapsa();
      (mockAxios.get as Mock).mockResolvedValue({ data: bytes(capsa) });

      const result = await service.getCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA');

      expect(result).toEqual(capsa);
      expect(mockAxios.get).toHaveBeenCalledWith('/api/capsas/capsa_AAAAAAAAAAAAAAAAAAAAAA', UNPARSED_BODY);
    });

    it('should read the response unparsed, as bytes', async () => {
      (mockAxios.get as Mock).mockResolvedValue({ data: bytes(createSampleCapsa()) });

      await service.getCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA');

      const config = (mockAxios.get as Mock).mock.calls[0]?.[1] as typeof UNPARSED_BODY;
      expect(config.responseType).toBe('arraybuffer');
      expect(config.transformResponse.map((transform) => transform('{"a":1}'))).toEqual(['{"a":1}']);
    });

    it.each<[string, (text: string) => unknown]>([
      ['text', (text) => text],
      ['an ArrayBuffer', (text) => new TextEncoder().encode(text).buffer],
      ['a Uint8Array', (text) => new TextEncoder().encode(text)],
    ])('should accept the capsa body as %s', async (_form, body) => {
      const capsa = createSampleCapsa();
      (mockAxios.get as Mock).mockResolvedValue({ data: body(JSON.stringify(capsa)) });

      await expect(service.getCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA')).resolves.toEqual(capsa);
    });

    it('should not verify the capsa: getCapsa returns what the server sent', async () => {
      const capsa = createSampleCapsa({ id: 'capsa_BBBBBBBBBBBBBBBBBBBBBB' });
      (mockAxios.get as Mock).mockResolvedValue({ data: bytes(capsa) });

      await expect(service.getCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA')).resolves.toEqual(capsa);
      expect(mockDecryptCapsa).not.toHaveBeenCalled();
    });

    it('should expose 404 ENVELOPE_NOT_FOUND verbatim', async () => {
      (mockAxios.get as Mock).mockRejectedValue(apiError(404, 'ENVELOPE_NOT_FOUND', 'Envelope not found'));

      await expect(service.getCapsa('capsa_FFFFFFFFFFFFFFFFFFFFFF')).rejects.toMatchObject({
        name: 'CapsaraCapsaError',
        code: 'ENVELOPE_NOT_FOUND',
        statusCode: 404,
        message: 'Envelope not found',
      });
    });

    it('should surface 410 ENVELOPE_EXPIRED with its details', async () => {
      const details = { status: 'expired', expiredAt: '2026-01-01T00:00:00.000Z' };
      (mockAxios.get as Mock).mockRejectedValue(apiError(410, 'ENVELOPE_EXPIRED', 'Capsa has expired', details));

      const error = await service.getCapsa('capsa_CCCCCCCCCCCCCCCCCCCCCC').catch((e: unknown) => e);

      expect(error).toBeInstanceOf(CapsaraCapsaError);
      expect(error).toMatchObject({ code: 'ENVELOPE_EXPIRED', statusCode: 410, details });
    });

    it('should surface 410 ENVELOPE_DELETED with its details', async () => {
      const details = { status: 'soft_deleted', deletedAt: '2026-02-01T00:00:00.000Z' };
      (mockAxios.get as Mock).mockRejectedValue(apiError(410, 'ENVELOPE_DELETED', 'Capsa was deleted', details));

      await expect(service.getCapsa('capsa_DDDDDDDDDDDDDDDDDDDDDD')).rejects.toMatchObject({
        code: 'ENVELOPE_DELETED',
        statusCode: 410,
        details,
      });
    });

    it('should expose retryAfter on 429', async () => {
      (mockAxios.get as Mock).mockRejectedValue({
        response: { status: 429, headers: { 'retry-after': '30' }, data: { error: { code: 'TOO_MANY_FAILURES', message: 'Slow down' } } },
      });

      await expect(service.getCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA')).rejects.toMatchObject({ code: 'TOO_MANY_FAILURES', retryAfter: 30 });
    });

    it.each<[string, unknown]>([
      ['HTML text', '<html>gateway</html>'],
      ['HTML bytes', Buffer.from('<html>gateway</html>')],
      ['an empty body', ''],
      ['empty bytes', Buffer.alloc(0)],
      ['JSON null', Buffer.from('null')],
      ['a JSON array', bytes([createSampleCapsa()])],
      ['a JSON number', Buffer.from('1')],
      ['a JSON string', Buffer.from('"capsa_AAAAAAAAAAAAAAAAAAAAAA"')],
      ['not bytes or text', null],
      ['an object the transport already parsed', createSampleCapsa()],
      ['an array the transport already parsed', [createSampleCapsa()]],
    ])('throws INVALID_RESPONSE for a 2xx body that is %s', async (_label, body) => {
      (mockAxios.get as Mock).mockResolvedValue({ status: 200, data: body });

      const error = await service.getCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA').catch((e: unknown) => e);

      expect(error).toBeInstanceOf(CapsaraCapsaError);
      expect(error).toMatchObject({ code: 'INVALID_RESPONSE', statusCode: 0, details: { capsaId: 'capsa_AAAAAAAAAAAAAAAAAAAAAA' } });
    });

    describe('a member name written twice in the capsa text', () => {
      const valid = JSON.stringify(createSampleCapsa());
      const cases: Array<[string, string, string, string]> = [
        [
          'the capsa itself',
          `{"id":"capsa_EEEEEEEEEEEEEEEEEEEEEE",${valid.slice(1)}`,
          'VALIDATION_ERROR',
          VALIDATION_MESSAGES.duplicateMember,
        ],
        [
          'a keychain entry',
          valid.replace('"party":"party_recipient"', '"party":"party_recipient","party":"party_other"'),
          'VALIDATION_ERROR',
          VALIDATION_MESSAGES.duplicateMember,
        ],
        [
          'accessControl',
          valid.replace('"accessControl":{', '"accessControl":{"expiresAt":"2099-01-01T00:00:00Z",'),
          'VALIDATION_ERROR',
          VALIDATION_MESSAGES.duplicateMember,
        ],
        [
          'creatorSigningKeys',
          valid.replace('"creatorSigningKeys":{', '"creatorSigningKeys":{"encryptionKeysHash":"00",'),
          'INVALID_PUBLIC_KEY',
          SUITE_MESSAGES.INVALID_PUBLIC_KEY,
        ],
        [
          'a signatures element',
          valid.replace('"algorithm":"ML-DSA-87"', '"algorithm":"ML-DSA-87","algorithm":"ECDSA-P384-SHA384"'),
          'INVALID_SIGNATURE_SET',
          SUITE_MESSAGES.INVALID_SIGNATURE_SET,
        ],
      ];

      it('the fixtures differ from the valid text only by a duplicate that JSON.parse would silently resolve', () => {
        for (const [where, text] of cases) {
          expect(text, where).not.toBe(valid);
          expect(() => JSON.parse(text) as unknown, where).not.toThrow();
        }
      });

      it.each(cases)('refuses one in %s', async (_where, text, code, message) => {
        for (const body of [Buffer.from(text), text]) {
          (mockAxios.get as Mock).mockResolvedValue({ status: 200, data: body });

          const error = await service.getCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA').catch((e: unknown) => e);

          expect(error).toBeInstanceOf(CapsaraCapsaError);
          expect(error).toMatchObject({ code, statusCode: 0, message, details: { capsaId: 'capsa_AAAAAAAAAAAAAAAAAAAAAA' } });
        }
      });

      it('never hands a capsa with a duplicate member name to the decryptor', async () => {
        (mockAxios.get as Mock).mockResolvedValue({ status: 200, data: Buffer.from(cases[0]![1]) });

        await expect(service.getDecryptedCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA', PRIVATE_KEY)).rejects.toMatchObject({ code: 'VALIDATION_ERROR' });
        expect(mockDecryptCapsa).not.toHaveBeenCalled();
      });

      it('refuses an unpaired surrogate in a member value with VALIDATION_ERROR', async () => {
        const text = valid.replace('"status":"active"', '"status":"\\ud800"');
        expect(text).not.toBe(valid);
        (mockAxios.get as Mock).mockResolvedValue({ status: 200, data: Buffer.from(text) });

        await expect(service.getCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA')).rejects.toMatchObject({
          code: 'VALIDATION_ERROR',
          statusCode: 0,
          message: VALIDATION_MESSAGES.notWellFormed,
        });
      });

      it('refuses capsa bytes that are not valid UTF-8 with VALIDATION_ERROR', async () => {
        const body = Buffer.concat([Buffer.from('{"id":"'), Buffer.from([0xff, 0xfe]), Buffer.from('"}')]);
        (mockAxios.get as Mock).mockResolvedValue({ status: 200, data: body });

        const error = await service.getCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA').catch((e: unknown) => e);

        expect(error).toBeInstanceOf(CapsaraCapsaError);
        expect(error).toMatchObject({
          code: 'VALIDATION_ERROR',
          statusCode: 0,
          message: VALIDATION_MESSAGES.notWellFormed,
          details: { capsaId: 'capsa_AAAAAAAAAAAAAAAAAAAAAA' },
        });
      });
    });

    it('passes the raw status through on a capsa and on list items', async () => {
      (mockAxios.get as Mock).mockResolvedValueOnce({ data: bytes(createSampleCapsa({ status: 'archived' })) });
      (mockAxios.get as Mock).mockResolvedValueOnce({
        data: {
          capsas: [
            { id: 'a', createdAt: 'x', creator: 'c', status: 'soft_deleted' },
            { id: 'b', createdAt: 'x', creator: 'c', status: 'archived' },
            { id: 'c', createdAt: 'x', creator: 'c' },
          ],
          pagination: { limit: 20, hasMore: false },
        },
      });

      expect((await service.getCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA')).status).toBe('archived');
      const list = await service.listCapsas();
      expect(list.capsas.map(c => c.status)).toEqual(['soft_deleted', 'archived', undefined]);
    });

    it('does not decrypt a 2xx body that is not an object', async () => {
      (mockAxios.get as Mock).mockResolvedValue({ status: 200, data: null });

      await expect(service.getDecryptedCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA', PRIVATE_KEY)).rejects.toMatchObject({ code: 'INVALID_RESPONSE' });
      expect(mockDecryptCapsa).not.toHaveBeenCalled();
    });
  });

  describe('getDecryptedCapsa', () => {
    it('should fetch the capsa and decrypt it without any party key lookup', async () => {
      const capsa = createSampleCapsa();
      const decrypted = { id: capsa.id } as DecryptedCapsa;
      const previous = testKeyBundle(2).privateKeyBundle;
      (mockAxios.get as Mock).mockResolvedValue({ data: bytes(capsa) });
      mockDecryptCapsa.mockReturnValue(decrypted);

      const result = await service.getDecryptedCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA', PRIVATE_KEY, {
        partyId: 'party_recipient',
        previousPrivateKeys: [previous],
      });

      expect(result).toBe(decrypted);
      expect(mockAxios.get).toHaveBeenCalledTimes(1);
      expect(mockAxios.get).toHaveBeenCalledWith('/api/capsas/capsa_AAAAAAAAAAAAAAAAAAAAAA', UNPARSED_BODY);
      expect(mockAxios.post).not.toHaveBeenCalled();
      expect(mockDecryptCapsa).toHaveBeenCalledWith(capsa, PRIVATE_KEY, {
        requestedId: 'capsa_AAAAAAAAAAAAAAAAAAAAAA',
        partyId: 'party_recipient',
        previousPrivateKeys: [previous],
        localKeychain: false,
      });
    });

    it('should pass the ID that was asked for as requestedId, whatever ID the response states', async () => {
      const capsa = createSampleCapsa({ id: 'capsa_BBBBBBBBBBBBBBBBBBBBBB' });
      (mockAxios.get as Mock).mockResolvedValue({ data: bytes(capsa) });
      mockDecryptCapsa.mockReturnValue({});

      await service.getDecryptedCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA', PRIVATE_KEY);

      expect(mockDecryptCapsa).toHaveBeenCalledWith(capsa, PRIVATE_KEY, { requestedId: 'capsa_AAAAAAAAAAAAAAAAAAAAAA', localKeychain: false });
    });

    it('should not let a caller option replace requestedId', async () => {
      const capsa = createSampleCapsa();
      (mockAxios.get as Mock).mockResolvedValue({ data: bytes(capsa) });
      mockDecryptCapsa.mockReturnValue({});
      const options = { partyId: 'party_recipient', requestedId: 'capsa_BBBBBBBBBBBBBBBBBBBBBB' };

      await service.getDecryptedCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA', PRIVATE_KEY, options);

      expect(mockDecryptCapsa).toHaveBeenCalledWith(capsa, PRIVATE_KEY, {
        partyId: 'party_recipient',
        requestedId: 'capsa_AAAAAAAAAAAAAAAAAAAAAA',
        localKeychain: false,
      });
    });

    it('should not let a caller option turn on localKeychain for a fetched capsa', async () => {
      const capsa = createSampleCapsa();
      (mockAxios.get as Mock).mockResolvedValue({ data: bytes(capsa) });
      mockDecryptCapsa.mockReturnValue({});
      const options = { partyId: 'party_recipient', localKeychain: true };

      await service.getDecryptedCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA', PRIVATE_KEY, options);

      expect(mockDecryptCapsa).toHaveBeenCalledWith(capsa, PRIVATE_KEY, {
        partyId: 'party_recipient',
        requestedId: 'capsa_AAAAAAAAAAAAAAAAAAAAAA',
        localKeychain: false,
      });
    });

    it('should default to no options besides requestedId', async () => {
      const capsa = createSampleCapsa();
      (mockAxios.get as Mock).mockResolvedValue({ data: bytes(capsa) });
      mockDecryptCapsa.mockReturnValue({});

      await service.getDecryptedCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA', PRIVATE_KEY);

      expect(mockDecryptCapsa).toHaveBeenCalledWith(capsa, PRIVATE_KEY, { requestedId: 'capsa_AAAAAAAAAAAAAAAAAAAAAA', localKeychain: false });
    });

    it('should propagate verification failures from the decryptor', async () => {
      const capsa = createSampleCapsa();
      delete capsa.creatorSigningKeys;
      (mockAxios.get as Mock).mockResolvedValue({ data: bytes(capsa) });
      mockDecryptCapsa.mockImplementation(() => {
        throw new CapsaraCapsaError('no key', 'SIGNATURE_KEY_MISSING', 0);
      });

      await expect(service.getDecryptedCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA', PRIVATE_KEY)).rejects.toMatchObject({
        code: 'SIGNATURE_KEY_MISSING',
      });
    });

    it('should not decrypt when the fetch fails', async () => {
      (mockAxios.get as Mock).mockRejectedValue(apiError(410, 'ENVELOPE_EXPIRED', 'Expired'));

      await expect(service.getDecryptedCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA', PRIVATE_KEY)).rejects.toMatchObject({ statusCode: 410 });
      expect(mockDecryptCapsa).not.toHaveBeenCalled();
    });

    describe('with the real decryptor', () => {
      beforeEach(async () => {
        const actual = await vi.importActual<typeof import('../../../../src/internal/decryptor/capsa-decryptor.js')>(
          '../../../../src/internal/decryptor/capsa-decryptor.js'
        );
        mockDecryptCapsa.mockImplementation(actual.decryptCapsa);
      });

      it('verifies and decrypts a real capsa served as bytes', async () => {
        const capsa = await buildTestCapsa({ subject: 'Quarterly report', body: 'Attached.' });
        const response = capsa.response();
        (mockAxios.get as Mock).mockResolvedValue({ data: bytes(response) });

        const decrypted = await service.getDecryptedCapsa(response.id, testKeyBundle(1).privateKeyBundle, {
          partyId: capsa.recipientId,
        });

        expect(decrypted.id).toBe(response.id);
        expect(decrypted.subject).toBe('Quarterly report');
        expect(decrypted.body).toBe('Attached.');
        expect(decrypted.creatorKeyFingerprint).toBe(testKeyBundle(0).publicKeyFingerprint);
        expect(decrypted.suite).toBe('CAPSARA-PQ1');
        expect(decrypted.version).toBe('3.0.0');
      });

      it('refuses a response that is a valid capsa but not the one asked for', async () => {
        const capsa = await buildTestCapsa();
        (mockAxios.get as Mock).mockResolvedValue({ data: bytes(capsa.response()) });

        const error = await service
          .getDecryptedCapsa('capsa_0000000000000000000000', testKeyBundle(1).privateKeyBundle, { partyId: capsa.recipientId })
          .catch((e: unknown) => e);

        expect(error).toBeInstanceOf(CapsaraCapsaError);
        expect(error).toMatchObject({
          code: 'SIGNATURE_VERIFICATION_FAILED',
          statusCode: 0,
          message: SUITE_MESSAGES.SIGNATURE_VERIFICATION_FAILED,
          details: { capsaId: 'capsa_0000000000000000000000' },
        });
      });

      it('refuses a capsa whose signed content was changed after signing', async () => {
        const capsa = await buildTestCapsa();
        const response = capsa.response();
        const tampered = { ...response, keyCommitment: 'f'.repeat(64) };
        (mockAxios.get as Mock).mockResolvedValue({ data: bytes(tampered) });

        await expect(
          service.getDecryptedCapsa(response.id, testKeyBundle(1).privateKeyBundle, { partyId: capsa.recipientId })
        ).rejects.toMatchObject({ code: 'SIGNATURE_VERIFICATION_FAILED', statusCode: 0 });
      });

      it('reports a capsa in the earlier format as UNSUPPORTED_SUITE', async () => {
        const capsa = await buildTestCapsa();
        const response = capsa.response();
        const old = { ...response, signature: { algorithm: 'RS256', protected: 'p', payload: 'q', signature: 's' } };
        (mockAxios.get as Mock).mockResolvedValue({ data: bytes(old) });

        await expect(
          service.getDecryptedCapsa(response.id, testKeyBundle(1).privateKeyBundle, { partyId: capsa.recipientId })
        ).rejects.toMatchObject({ code: 'UNSUPPORTED_SUITE', statusCode: 0, message: SUITE_MESSAGES.UNSUPPORTED_SUITE });
      });
    });
  });

  describe('listCapsas', () => {
    it('should list capsas without filters', async () => {
      const response: CapsaListResponse = {
        capsas: [summary('capsa_1'), summary('capsa_2')],
        pagination: { limit: 20, hasMore: false },
      };
      (mockAxios.get as Mock).mockResolvedValue({ data: response });

      const result = await service.listCapsas();

      expect(result.capsas).toHaveLength(2);
      expect(result.pagination.hasMore).toBe(false);
      expect(mockAxios.get).toHaveBeenCalledWith('/api/capsas', { params: undefined });
    });

    it('should pass filters, including soft_deleted status', async () => {
      (mockAxios.get as Mock).mockResolvedValue({ data: { capsas: [], pagination: { limit: 10, hasMore: false } } });

      await service.listCapsas({ status: 'soft_deleted', limit: 10 });

      expect(mockAxios.get).toHaveBeenCalledWith('/api/capsas', { params: { status: 'soft_deleted', limit: 10 } });
    });

    it('should return cursors', async () => {
      (mockAxios.get as Mock).mockResolvedValue({
        data: { capsas: [summary('capsa_3')], pagination: { limit: 1, hasMore: true, nextCursor: 'n', prevCursor: 'p' } },
      });

      const result = await service.listCapsas({ limit: 1, after: 'c' });

      expect(result.pagination).toEqual({ limit: 1, hasMore: true, nextCursor: 'n', prevCursor: 'p' });
    });

    it.each([
      ['null', null],
      ['an array', [summary('capsa_1')]],
      ['HTML text', '<html>gateway</html>'],
      ['an object without capsas', { pagination: { limit: 5, hasMore: false } }],
      ['capsas that is not an array', { capsas: 'capsa_1' }],
    ])('fails the whole call with INVALID_RESPONSE when the body is %s', async (_label, body) => {
      (mockAxios.get as Mock).mockResolvedValue({ data: body });

      await expect(service.listCapsas({ limit: 5 })).rejects.toMatchObject({
        name: 'CapsaraCapsaError',
        code: parityVectors.invalidResponse.code,
        statusCode: parityVectors.invalidResponse.statusCode,
        message: parityVectors.invalidResponse.listMessage,
      });
    });

    it.each([
      ['an item that is not an object', 'capsa_1'],
      ['an item without id', { createdAt: 't', creator: 'p' }],
      ['an item with an empty id', { id: '', createdAt: 't', creator: 'p' }],
      ['an item without createdAt', { id: 'capsa_1', creator: 'p' }],
      ['an item without creator', { id: 'capsa_1', createdAt: 't' }],
      ['a numeric status', { id: 'capsa_1', createdAt: 't', creator: 'p', status: 1 }],
      ['a numeric expiresAt', { id: 'capsa_1', createdAt: 't', creator: 'p', expiresAt: 5 }],
    ])('fails the whole call with INVALID_RESPONSE for %s, dropping nothing silently', async (_label, item) => {
      (mockAxios.get as Mock).mockResolvedValue({
        data: { capsas: [summary('capsa_0'), item], pagination: { limit: 20, hasMore: false } },
      });

      await expect(service.listCapsas()).rejects.toMatchObject({
        code: 'INVALID_RESPONSE',
        statusCode: 0,
        message: parityVectors.invalidResponse.listMessage,
      });
    });

    it.each([
      ['pagination that is an array', []],
      ['a string limit', { limit: '20' }],
      ['a string hasMore', { hasMore: 'yes' }],
    ])('fails the whole call with INVALID_RESPONSE for %s', async (_label, pagination) => {
      (mockAxios.get as Mock).mockResolvedValue({ data: { capsas: [], pagination } });

      await expect(service.listCapsas()).rejects.toMatchObject({ code: 'INVALID_RESPONSE', statusCode: 0 });
    });

    it('applies the one pagination rule of every SDK to the shared list vectors', async () => {
      // A missing or null pagination, or a null field inside it, counts as absent (defaults, the
      // caller's limit kept); a limit that is not a non-negative integer, or a field of the wrong
      // type, is INVALID_RESPONSE
      const { listPagination } = parityVectors;
      for (const expected of listPagination.accepted) {
        (mockAxios.get as Mock).mockResolvedValue({ data: expected.body });
        const result = await service.listCapsas({ limit: listPagination.callerLimit });
        expect(result.pagination, expected.name).toEqual({
          limit: expected.limit,
          hasMore: expected.hasMore,
          nextCursor: expected.nextCursor ?? undefined,
          prevCursor: expected.prevCursor ?? undefined,
        });
      }
      for (const rejected of listPagination.rejected) {
        (mockAxios.get as Mock).mockResolvedValue({ data: rejected.body });
        await expect(service.listCapsas({ limit: listPagination.callerLimit }), rejected.name).rejects.toMatchObject({
          code: 'INVALID_RESPONSE',
          statusCode: 0,
          message: listPagination.message,
        });
      }
    });

    it('refuses a date filter that is not RFC 3339 before any request, with VALIDATION_ERROR (shared vectors)', async () => {
      const { dates } = parityVectors;
      for (const name of ['startDate', 'endDate', 'expiringBefore'] as const) {
        for (const text of dates.rejected) {
          (mockAxios.get as Mock).mockClear();
          await expect(service.listCapsas({ [name]: text }), `${name} ${JSON.stringify(text)}`).rejects.toMatchObject({
            name: 'CapsaraError',
            code: 'VALIDATION_ERROR',
            statusCode: 0,
            message: `Invalid ${name}: ${text}. ${dates.rule}`,
          });
          expect(mockAxios.get).not.toHaveBeenCalled();
        }
        for (const { text } of dates.accepted) {
          (mockAxios.get as Mock).mockResolvedValue({ data: { capsas: [] } });
          await service.listCapsas({ [name]: text });
          expect(mockAxios.get).toHaveBeenLastCalledWith('/api/capsas', { params: { [name]: text } });
        }
      }
    });

    it('accepts a null status and a missing pagination, as the server may send them', async () => {
      (mockAxios.get as Mock).mockResolvedValue({
        data: { capsas: [{ id: 'capsa_1', createdAt: 't', creator: 'p', status: null }] },
      });

      const result = await service.listCapsas({ limit: 5 });

      expect(result.capsas).toHaveLength(1);
      expect(result.pagination).toEqual({ limit: 5, hasMore: false, nextCursor: undefined, prevCursor: undefined });
    });

    it('should default the limit when neither response nor filters give one', async () => {
      (mockAxios.get as Mock).mockResolvedValue({ data: { capsas: [] } });

      expect((await service.listCapsas()).pagination.limit).toBe(20);
    });

    it('should expose VALIDATION_ERROR array details', async () => {
      const issues = [{ path: 'limit', message: 'Too big' }];
      (mockAxios.get as Mock).mockRejectedValue(apiError(400, 'VALIDATION_ERROR', 'Invalid query', issues));

      await expect(service.listCapsas({ limit: 5000 })).rejects.toMatchObject({ code: 'VALIDATION_ERROR', details: issues });
    });
  });

  describe('deleteCapsa', () => {
    it('should delete capsa by ID', async () => {
      (mockAxios.delete as Mock).mockResolvedValue({ data: {} });

      await service.deleteCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA');

      expect(mockAxios.delete).toHaveBeenCalledWith('/api/capsas/capsa_AAAAAAAAAAAAAAAAAAAAAA');
    });

    it('should expose PERMISSION_DENIED verbatim', async () => {
      (mockAxios.delete as Mock).mockRejectedValue(apiError(403, 'PERMISSION_DENIED', 'Only the creator can delete'));

      await expect(service.deleteCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA')).rejects.toMatchObject({ code: 'PERMISSION_DENIED', statusCode: 403 });
    });

    it('should tolerate a non-JSON error body', async () => {
      (mockAxios.delete as Mock).mockRejectedValue({ response: { status: 502, data: '<html></html>' } });

      await expect(service.deleteCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA')).rejects.toMatchObject({ code: 'HTTP_502', message: 'Bad Gateway' });
    });
  });

  describe('a capsa ID that is not one', () => {
    const cases: Array<[string, unknown]> = [
      ['too short', 'capsa_123'],
      ['one character too long', 'capsa_AAAAAAAAAAAAAAAAAAAAAAA'],
      ['without the prefix', 'AAAAAAAAAAAAAAAAAAAAAAAAAAAA'],
      ['with a path separator', 'capsa_AAAAAAAAAAAAAAAAAAAA/x'],
      ['dot segments to another route', '../account/key'],
      ['with a query', 'capsa_AAAAAAAAAAAAAAAAAAAA?x'],
      ['with a fragment', 'capsa_AAAAAAAAAAAAAAAAAAAA#x'],
      ['with a trailing line feed', 'capsa_AAAAAAAAAAAAAAAAAAAAAA\n'],
      ['empty', ''],
      ['not a string', 42],
      ['undefined', undefined],
    ];
    const expected = { name: 'CapsaraError', code: 'VALIDATION_ERROR', statusCode: 0, message: INVALID_CAPSA_ID_MESSAGE };

    it.each(cases)('getCapsa refuses an ID that is %s before any request', async (_label, id) => {
      await expect(service.getCapsa(id as string)).rejects.toMatchObject(expected);
      expect(mockAxios.get).not.toHaveBeenCalled();
    });

    it.each(cases)('getDecryptedCapsa refuses an ID that is %s before any request or decryption', async (_label, id) => {
      await expect(service.getDecryptedCapsa(id as string, PRIVATE_KEY)).rejects.toMatchObject(expected);
      expect(mockAxios.get).not.toHaveBeenCalled();
      expect(mockDecryptCapsa).not.toHaveBeenCalled();
    });

    it.each(cases)('deleteCapsa refuses an ID that is %s before any request', async (_label, id) => {
      await expect(service.deleteCapsa(id as string)).rejects.toMatchObject(expected);
      expect(mockAxios.delete).not.toHaveBeenCalled();
    });
  });
});
