/**
 * Tests for key-service.ts - Party key management
 * @file tests/unit/internal/services/key-service.test.ts
 */

import { describe, it, expect, vi, beforeEach, type Mock } from 'vitest';
import type { AxiosInstance, InternalAxiosRequestConfig } from 'axios';
import type { PartyKey } from '../../../../src/types/index.js';

// Use vi.hoisted for mock functions
const { mockAxiosCreate, mockConfigureRetryInterceptor } = vi.hoisted(() => ({
  mockAxiosCreate: vi.fn(),
  mockConfigureRetryInterceptor: vi.fn(),
}));

// Mock axios
vi.mock('axios', () => ({
  default: {
    create: mockAxiosCreate,
  },
}));

// Mock http-client
vi.mock('../../../../src/internal/config/http-client.js', () => ({
  createAxiosConfig: vi.fn().mockReturnValue({
    baseURL: 'https://api.example.com',
    timeout: 60000,
    headers: {
      'Content-Type': 'application/json',
    },
  }),
  configureRetryInterceptor: mockConfigureRetryInterceptor,
  DEFAULT_TIMEOUT_CONFIG: {
    apiTimeout: 60000,
    uploadTimeout: 120000,
    downloadTimeout: 30000,
    requestTimeout: 30000,
    maxSockets: 50,
    keepAlive: true,
  },
}));

import {
  INVALID_PARTY_KEYS_RESPONSE_MESSAGE,
  KeyManager,
  readPartyKeysBody,
  type KeyManagerOptions,
} from '../../../../src/internal/services/key-service.js';
import { CapsaraError } from '../../../../src/errors/capsara-error.js';
import { CapsaraAuthError } from '../../../../src/errors/auth-error.js';
import { SUITE_MESSAGES, UNPARSED_BODY, VALIDATION_MESSAGES } from '../../../../src/internal/crypto/suite.js';
import { parityVectors } from '../../../fixtures/parity-vectors.js';
import { testKeyBundle, testPartyKey } from '../../../fixtures/key-bundles.js';

/** A party keys response body as the transport delivers it: unparsed bytes. */
function bytes(body: unknown): Buffer {
  return Buffer.from(JSON.stringify(body));
}

// Helper to create mock axios instance with request interceptor support
function createMockAxiosInstance(): AxiosInstance & {
  interceptorCallbacks: Array<(config: InternalAxiosRequestConfig) => InternalAxiosRequestConfig>;
} {
  const interceptorCallbacks: Array<(config: InternalAxiosRequestConfig) => InternalAxiosRequestConfig> = [];

  return {
    get: vi.fn(),
    post: vi.fn(),
    put: vi.fn(),
    delete: vi.fn(),
    patch: vi.fn(),
    request: vi.fn(),
    head: vi.fn(),
    options: vi.fn(),
    defaults: {},
    interceptors: {
      request: {
        use: vi.fn((callback: (config: InternalAxiosRequestConfig) => InternalAxiosRequestConfig) => {
          interceptorCallbacks.push(callback);
          return interceptorCallbacks.length - 1;
        }),
        eject: vi.fn(),
        clear: vi.fn(),
      },
      response: { use: vi.fn(), eject: vi.fn(), clear: vi.fn() },
    },
    interceptorCallbacks,
  } as unknown as AxiosInstance & {
    interceptorCallbacks: Array<(config: InternalAxiosRequestConfig) => InternalAxiosRequestConfig>;
  };
}

describe('KeyManager', () => {
  let mockAxios: ReturnType<typeof createMockAxiosInstance>;

  beforeEach(() => {
    vi.clearAllMocks();
    mockAxios = createMockAxiosInstance();
    mockAxiosCreate.mockReturnValue(mockAxios);
  });

  describe('constructor', () => {
    it('should create axios instance with base URL', () => {
      const getToken = vi.fn().mockReturnValue('test-token');

      new KeyManager('https://api.example.com', getToken);

      expect(mockAxiosCreate).toHaveBeenCalled();
      expect(mockConfigureRetryInterceptor).toHaveBeenCalled();
    });

    it('should accept custom timeout options', () => {
      const getToken = vi.fn().mockReturnValue(null);
      const options: KeyManagerOptions = {
        timeout: {
          apiTimeout: 30000,
        },
      };

      new KeyManager('https://api.example.com', getToken, options);

      expect(mockAxiosCreate).toHaveBeenCalled();
    });

    it('should accept custom retry options', () => {
      const getToken = vi.fn().mockReturnValue(null);
      const options: KeyManagerOptions = {
        retry: {
          maxRetries: 5,
          baseDelay: 2000,
        },
      };

      new KeyManager('https://api.example.com', getToken, options);

      expect(mockConfigureRetryInterceptor).toHaveBeenCalledWith(
        mockAxios,
        expect.objectContaining({ maxRetries: 5, baseDelay: 2000 })
      );
    });

    it('should configure auth interceptor', () => {
      const getToken = vi.fn().mockReturnValue('test-token');

      new KeyManager('https://api.example.com', getToken);

      expect(mockAxios.interceptors.request.use).toHaveBeenCalled();
    });

    it('should add bearer token when available', () => {
      const getToken = vi.fn().mockReturnValue('my-auth-token');

      new KeyManager('https://api.example.com', getToken);

      // Get the interceptor callback
      const callback = mockAxios.interceptorCallbacks[0]!;
      const config = { headers: {} } as InternalAxiosRequestConfig;
      const result = callback(config);

      expect(result.headers.Authorization).toBe('Bearer my-auth-token');
    });

    it('should not add auth header when token is null', () => {
      const getToken = vi.fn().mockReturnValue(null);

      new KeyManager('https://api.example.com', getToken);

      // Get the interceptor callback
      const callback = mockAxios.interceptorCallbacks[0]!;
      const config = { headers: {} } as InternalAxiosRequestConfig;
      const result = callback(config);

      expect(result.headers.Authorization).toBeUndefined();
    });
  });

  describe('fetchPartyKeys', () => {
    it('should fetch multiple party keys', async () => {
      const partyKeys: PartyKey[] = [
        testPartyKey('party_1', 0),
        testPartyKey('party_2', 1),
        testPartyKey('party_3', 2),
      ];

      (mockAxios.post as Mock).mockResolvedValue({
        data: bytes({ parties: partyKeys }),
      });

      const getToken = vi.fn().mockReturnValue('test-token');
      const manager = new KeyManager('https://api.example.com', getToken);

      const result = await manager.fetchPartyKeys(['party_1', 'party_2', 'party_3']);

      expect(result).toEqual(partyKeys);
      expect(result).toHaveLength(3);
      expect(result[1]?.publicKeyBundle).toEqual(testKeyBundle(1).publicKeyBundle);
      expect(result[1]?.fingerprint).toBe(testKeyBundle(1).publicKeyFingerprint);
      expect(mockAxios.post).toHaveBeenCalledWith(
        '/api/party/keys',
        { ids: ['party_1', 'party_2', 'party_3'] },
        UNPARSED_BODY
      );
    });

    it('should read the response unparsed, as bytes', async () => {
      (mockAxios.post as Mock).mockResolvedValue({ data: bytes({ parties: [] }) });
      const manager = new KeyManager('https://api.example.com', vi.fn().mockReturnValue('t'));

      await manager.fetchPartyKeys(['party_1']);

      const config = (mockAxios.post as Mock).mock.calls[0]?.[2] as typeof UNPARSED_BODY;
      expect(config.responseType).toBe('arraybuffer');
      expect(config.transformResponse.map((transform) => transform('{"a":1}'))).toEqual(['{"a":1}']);
    });

    it('should accept the response as text', async () => {
      const partyKeys = [testPartyKey('party_1', 0)];
      (mockAxios.post as Mock).mockResolvedValue({ data: JSON.stringify({ parties: partyKeys }) });
      const manager = new KeyManager('https://api.example.com', vi.fn().mockReturnValue('t'));

      await expect(manager.fetchPartyKeys(['party_1'])).resolves.toEqual(partyKeys);
    });

    it('should return a public key bundle of any JSON type untouched: the builder validates it', async () => {
      const parties = [{ id: 'party_1', publicKeyBundle: 'not a bundle', fingerprint: 'f'.repeat(64) }];
      (mockAxios.post as Mock).mockResolvedValue({ data: bytes({ parties }) });
      const manager = new KeyManager('https://api.example.com', vi.fn().mockReturnValue('t'));

      await expect(manager.fetchPartyKeys(['party_1'])).resolves.toEqual(parties);
    });

    it('should return empty array when no parties found', async () => {
      (mockAxios.post as Mock).mockResolvedValue({
        data: bytes({ parties: [] }),
      });

      const getToken = vi.fn().mockReturnValue('test-token');
      const manager = new KeyManager('https://api.example.com', getToken);

      const result = await manager.fetchPartyKeys(['nonexistent_1', 'nonexistent_2']);

      expect(result).toEqual([]);
    });

    it('should include delegates in response', async () => {
      const partyKeys: PartyKey[] = [
        testPartyKey('party_1', 0),
        testPartyKey('delegate_of_party_1', 1, ['party_1']),
      ];

      (mockAxios.post as Mock).mockResolvedValue({
        data: bytes({ parties: partyKeys }),
      });

      const getToken = vi.fn().mockReturnValue('test-token');
      const manager = new KeyManager('https://api.example.com', getToken);

      const result = await manager.fetchPartyKeys(['party_1']);

      // fetchPartyKeys includes delegates
      expect(result).toHaveLength(2);
      expect(result[0]?.id).toBe('party_1');
      expect(result[1]?.id).toBe('delegate_of_party_1');
      expect(result[1]?.isDelegate).toEqual(['party_1']);
    });

    it('should handle large batches via POST', async () => {
      const largePartyIds = Array.from({ length: 100 }, (_, i) => `party_${i}`);
      const partyKeys: PartyKey[] = largePartyIds.map((id) => keyFor(id));

      (mockAxios.post as Mock).mockResolvedValue({
        data: bytes({ parties: partyKeys }),
      });

      const getToken = vi.fn().mockReturnValue('test-token');
      const manager = new KeyManager('https://api.example.com', getToken);

      const result = await manager.fetchPartyKeys(largePartyIds);

      expect(result).toHaveLength(100);
      expect(mockAxios.post).toHaveBeenCalledWith('/api/party/keys', { ids: largePartyIds }, UNPARSED_BODY);
    });

    /** A party record for any id; every one carries test key bundle 0. */
    function keyFor(id: string, isDelegate?: string[]): PartyKey {
      return testPartyKey(id, 0, isDelegate);
    }

    it('sends exactly 500 ids in one request', async () => {
      const ids = Array.from({ length: 500 }, (_, i) => `party_${i}`);
      (mockAxios.post as Mock).mockResolvedValue({ data: bytes({ parties: [] }) });
      const manager = new KeyManager('https://api.example.com', vi.fn().mockReturnValue('t'));

      await manager.fetchPartyKeys(ids);

      expect(mockAxios.post).toHaveBeenCalledTimes(1);
    });

    it('splits more than 500 ids into sequential requests of at most 500 and concatenates the results', async () => {
      const ids = Array.from({ length: 1201 }, (_, i) => `party_${i}`);
      (mockAxios.post as Mock).mockImplementation(async (_url: string, body: { ids: string[] }) => ({
        data: bytes({ parties: body.ids.map(id => keyFor(id)) }),
      }));
      const manager = new KeyManager('https://api.example.com', vi.fn().mockReturnValue('t'));

      const result = await manager.fetchPartyKeys(ids);

      const sent = (mockAxios.post as Mock).mock.calls.map(call => (call[1] as { ids: string[] }).ids);
      expect(sent.map(chunk => chunk.length)).toEqual([500, 500, 201]);
      expect(sent.flat()).toEqual(ids);
      expect(result.map(p => p.id)).toEqual(ids);
    });

    it('drops duplicate ids before splitting', async () => {
      const ids = [...Array.from({ length: 500 }, (_, i) => `party_${i}`), 'party_0', 'party_1'];
      (mockAxios.post as Mock).mockResolvedValue({ data: bytes({ parties: [] }) });
      const manager = new KeyManager('https://api.example.com', vi.fn().mockReturnValue('t'));

      await manager.fetchPartyKeys(ids);

      expect(mockAxios.post).toHaveBeenCalledTimes(1);
    });

    it('merges a party returned by several requests, combining whom it acts for', async () => {
      const ids = Array.from({ length: 501 }, (_, i) => `party_${i}`);
      (mockAxios.post as Mock)
        .mockResolvedValueOnce({ data: bytes({ parties: [keyFor('party_0'), keyFor('delegate_d', ['party_0'])] }) })
        .mockResolvedValueOnce({ data: bytes({ parties: [keyFor('party_500'), keyFor('delegate_d', ['party_500'])] }) });
      const manager = new KeyManager('https://api.example.com', vi.fn().mockReturnValue('t'));

      const result = await manager.fetchPartyKeys(ids);

      expect(result.filter(p => p.id === 'delegate_d')).toEqual([keyFor('delegate_d', ['party_0', 'party_500'])]);
      expect(result.map(p => p.id)).toEqual(['party_0', 'delegate_d', 'party_500']);
    });

    it('keeps the first entry for a party repeated without delegate info', async () => {
      const ids = Array.from({ length: 501 }, (_, i) => `party_${i}`);
      (mockAxios.post as Mock)
        .mockResolvedValueOnce({ data: bytes({ parties: [keyFor('shared')] }) })
        .mockResolvedValueOnce({ data: bytes({ parties: [{ ...keyFor('shared'), fingerprint: 'other' }] }) });
      const manager = new KeyManager('https://api.example.com', vi.fn().mockReturnValue('t'));

      const result = await manager.fetchPartyKeys(ids);

      expect(result).toEqual([keyFor('shared')]);
    });

    it('refuses a boolean delegate flag: the server sends isDelegate only as a list of party ids', async () => {
      const ids = Array.from({ length: 501 }, (_, i) => `party_${i}`);
      (mockAxios.post as Mock)
        .mockResolvedValueOnce({ data: bytes({ parties: [keyFor('shared')] }) })
        .mockResolvedValueOnce({ data: bytes({ parties: [{ ...keyFor('shared'), isDelegate: true }] }) });
      const manager = new KeyManager('https://api.example.com', vi.fn().mockReturnValue('t'));

      await expect(manager.fetchPartyKeys(ids)).rejects.toMatchObject({ code: 'INVALID_RESPONSE', statusCode: 0 });
    });

    it('propagates a failure of a later request', async () => {
      const ids = Array.from({ length: 501 }, (_, i) => `party_${i}`);
      (mockAxios.post as Mock)
        .mockResolvedValueOnce({ data: bytes({ parties: [] }) })
        .mockRejectedValueOnce(new Error('Service unavailable'));
      const manager = new KeyManager('https://api.example.com', vi.fn().mockReturnValue('t'));

      await expect(manager.fetchPartyKeys(ids)).rejects.toThrow('Service unavailable');
    });

    describe('failures', () => {
      function manager(): KeyManager {
        return new KeyManager('https://api.example.com', vi.fn().mockReturnValue('t'));
      }

      it('passes the server code, status and message through', async () => {
        // The error body of an unparsed request arrives as bytes too
        (mockAxios.post as Mock).mockRejectedValue({
          response: { status: 403, data: bytes({ error: { code: 'FORBIDDEN', message: 'Not allowed to look up these parties' } }) },
        });

        const error = await manager().fetchPartyKeys(['party_1']).catch((e: unknown) => e);

        expect(error).toBeInstanceOf(CapsaraError);
        expect(error).toMatchObject({ code: 'FORBIDDEN', statusCode: 403, message: 'Not allowed to look up these parties' });
      });

      it('reports an unreachable API as NETWORK_ERROR', async () => {
        (mockAxios.post as Mock).mockRejectedValue({ request: {}, code: 'ECONNRESET', message: 'socket hang up' });

        await expect(manager().fetchPartyKeys(['party_1'])).rejects.toMatchObject({
          code: 'NETWORK_ERROR',
          statusCode: 0,
          details: { originalError: 'socket hang up' },
        });
      });

      it('reports a timeout as NETWORK_ERROR', async () => {
        (mockAxios.post as Mock).mockRejectedValue({ request: {}, code: 'ECONNABORTED', message: 'timeout of 720000ms exceeded' });

        await expect(manager().fetchPartyKeys(['party_1'])).rejects.toMatchObject({ code: 'NETWORK_ERROR', statusCode: 0 });
      });

      it('passes an auth error from a failed refresh through unchanged', async () => {
        const auth = new CapsaraAuthError('Refresh token revoked', 'INVALID_REFRESH_TOKEN', 401);
        (mockAxios.post as Mock).mockRejectedValue(auth);

        await expect(manager().fetchPartyKeys(['party_1'])).rejects.toBe(auth);
      });

      it.each<[string, unknown]>([
        ['HTML text', '<html>gateway</html>'],
        ['HTML bytes', Buffer.from('<html>gateway</html>')],
        ['an empty body', ''],
        ['empty bytes', Buffer.alloc(0)],
        ['JSON null', Buffer.from('null')],
        ['a JSON array', bytes([keyFor('party_1')])],
        ['a body that is not bytes or text', null],
        ['a body the transport already parsed', { parties: [keyFor('party_1')] }],
      ])('reports a 200 with %s as INVALID_RESPONSE', async (_label, body) => {
        (mockAxios.post as Mock).mockResolvedValue({ status: 200, data: body });

        await expect(manager().fetchPartyKeys(['party_1'])).rejects.toMatchObject({
          name: 'CapsaraError',
          code: 'INVALID_RESPONSE',
          statusCode: 0,
        });
      });

      it.each([
        ['missing', {}],
        ['null', { parties: null }],
        ['not an array', { parties: 'party_1' }],
      ])('fails with INVALID_RESPONSE when parties is %s (the server always sends an array)', async (_label, body) => {
        (mockAxios.post as Mock).mockResolvedValue({ status: 200, data: bytes(body) });

        await expect(manager().fetchPartyKeys(['party_1'])).rejects.toMatchObject({
          code: 'INVALID_RESPONSE',
          statusCode: 0,
          message: parityVectors.partyKeys.message,
        });
      });

      it('accepts the server shape and refuses every malformed body in the shared vectors', async () => {
        // The server always writes id, publicKeyBundle and fingerprint; isDelegate only as a list
        (mockAxios.post as Mock).mockResolvedValue({ status: 200, data: bytes(parityVectors.partyKeys.valid) });
        await expect(manager().fetchPartyKeys(['party_1', 'party_2'])).resolves.toEqual(parityVectors.partyKeys.valid.parties);

        for (const { name, body } of parityVectors.partyKeys.malformed) {
          (mockAxios.post as Mock).mockResolvedValue({ status: 200, data: bytes(body) });
          await expect(manager().fetchPartyKeys(['party_1', 'party_2']), name).rejects.toMatchObject({
            name: 'CapsaraError',
            code: 'INVALID_RESPONSE',
            statusCode: 0,
            message: parityVectors.partyKeys.message,
          });
        }
      });

      const bundle = testKeyBundle(1).publicKeyBundle;
      const fingerprint = testKeyBundle(1).publicKeyFingerprint;

      it.each<[string, unknown]>([
        ['a record that is not an object', 'party_2'],
        ['a record without id', { publicKeyBundle: bundle, fingerprint }],
        ['a record with an empty id', { id: '', publicKeyBundle: bundle, fingerprint }],
        ['a record without publicKeyBundle', { id: 'party_2', fingerprint }],
        ['a null publicKeyBundle', { id: 'party_2', publicKeyBundle: null, fingerprint }],
        ['a record that still names its key publicKey', { id: 'party_2', publicKey: bundle, fingerprint }],
        ['a record without fingerprint', { id: 'party_2', publicKeyBundle: bundle }],
        ['an empty fingerprint', { id: 'party_2', publicKeyBundle: bundle, fingerprint: '' }],
        ['a numeric fingerprint', { id: 'party_2', publicKeyBundle: bundle, fingerprint: 5 }],
        ['an isDelegate that is a string', { id: 'party_2', publicKeyBundle: bundle, fingerprint, isDelegate: 'party_1' }],
        ['an isDelegate list with a non-string', { id: 'party_2', publicKeyBundle: bundle, fingerprint, isDelegate: ['party_1', 7] }],
      ])('fails the whole lookup with INVALID_RESPONSE for %s, dropping nothing silently', async (_label, record) => {
        (mockAxios.post as Mock).mockResolvedValue({ status: 200, data: bytes({ parties: [keyFor('party_1'), record] }) });

        await expect(manager().fetchPartyKeys(['party_1', 'party_2'])).rejects.toMatchObject({
          name: 'CapsaraError',
          code: 'INVALID_RESPONSE',
          statusCode: 0,
          message: 'The server returned an unexpected party keys response body.',
        });
      });

      describe('a member name written twice in the response text', () => {
        const record = testPartyKey('party_2', 1);
        const valid = JSON.stringify({ parties: [keyFor('party_1'), record] });
        /** One member name of party_2's public key bundle (the second "suite" in the text) written twice. */
        const insideBundle = valid.replace(/("suite":"CAPSARA-PQ1")(?![\s\S]*"suite":"CAPSARA-PQ1")/, '$1,$1');
        /** One member name of a party record written twice. */
        const insideRecord = valid.replace('"id":"party_2"', '"id":"party_2","id":"party_2"');
        /** One member name of the response itself written twice. */
        const atTopLevel = `{"parties":[],${valid.slice(1)}`;
        const asBytesAndText = (text: string): Array<[string, Buffer | string]> => [['bytes', Buffer.from(text)], ['text', text]];

        it('the fixtures hold a duplicate that JSON.parse would silently resolve', () => {
          for (const text of [insideBundle, insideRecord, atTopLevel]) {
            expect(text).not.toBe(valid);
            expect(() => JSON.parse(text) as unknown).not.toThrow();
          }
          expect(insideBundle.match(/"suite"/g)).toHaveLength(3);
          expect(insideRecord.match(/"id":"party_2"/g)).toHaveLength(2);
          expect(atTopLevel.match(/"parties"/g)).toHaveLength(2);
        });

        it('accepts the same text without the duplicate', async () => {
          (mockAxios.post as Mock).mockResolvedValue({ status: 200, data: Buffer.from(valid) });

          await expect(manager().fetchPartyKeys(['party_1', 'party_2'])).resolves.toEqual([keyFor('party_1'), record]);
        });

        it.each(asBytesAndText(insideBundle))(
          'refuses one inside a party publicKeyBundle with INVALID_PUBLIC_KEY (%s)',
          async (_form, body) => {
            (mockAxios.post as Mock).mockResolvedValue({ status: 200, data: body });

            const error = await manager().fetchPartyKeys(['party_1', 'party_2']).catch((e: unknown) => e);

            expect(error).toBeInstanceOf(CapsaraError);
            expect(error).toMatchObject({ code: 'INVALID_PUBLIC_KEY', statusCode: 0, message: SUITE_MESSAGES.INVALID_PUBLIC_KEY });
          }
        );

        it.each([
          ...asBytesAndText(insideRecord).map(([form, body]): [string, Buffer | string] => [`a party record, ${form}`, body]),
          ...asBytesAndText(atTopLevel).map(([form, body]): [string, Buffer | string] => [`the response, ${form}`, body]),
        ])('refuses one elsewhere with VALIDATION_ERROR (%s)', async (_where, body) => {
          (mockAxios.post as Mock).mockResolvedValue({ status: 200, data: body });

          const error = await manager().fetchPartyKeys(['party_1', 'party_2']).catch((e: unknown) => e);

          expect(error).toBeInstanceOf(CapsaraError);
          expect(error).toMatchObject({ code: 'VALIDATION_ERROR', statusCode: 0, message: VALIDATION_MESSAGES.duplicateMember });
        });

        it('refuses response bytes that are not valid UTF-8 with INVALID_RESPONSE', async () => {
          (mockAxios.post as Mock).mockResolvedValue({ status: 200, data: Buffer.from([0x7b, 0x22, 0xff, 0x22, 0x3a, 0x31, 0x7d]) });

          await expect(manager().fetchPartyKeys(['party_1'])).rejects.toMatchObject({
            code: 'INVALID_RESPONSE',
            statusCode: 0,
            message: INVALID_PARTY_KEYS_RESPONSE_MESSAGE,
          });
        });

        it('refuses an escaped unpaired surrogate with VALIDATION_ERROR and the not-well-formed message', async () => {
          const text = valid.replace('"id":"party_2"', '"id":"party_2\\ud800"');
          expect(text).not.toBe(valid);
          (mockAxios.post as Mock).mockResolvedValue({ status: 200, data: Buffer.from(text) });

          await expect(manager().fetchPartyKeys(['party_1', 'party_2'])).rejects.toMatchObject({
            code: 'VALIDATION_ERROR',
            statusCode: 0,
            message: VALIDATION_MESSAGES.notWellFormed,
          });
        });
      });

      describe('text nested deeper than 64 levels', () => {
        const nestedArrays = (depth: number): string => `${'['.repeat(depth)}${']'.repeat(depth)}`;
        // A duplicate member that comes before the point where the text gets too deep
        const duplicateThenDeep = `{"parties":[],"parties":[],"x":${nestedArrays(65)}}`;

        it.each([
          ['65 open arrays', nestedArrays(65)],
          ['a party record that holds 65 open arrays', `{"parties":[{"id":"party_1","deep":${nestedArrays(65)}}]}`],
          ['a duplicate followed by 65 open arrays', duplicateThenDeep],
        ])('is not JSON: INVALID_RESPONSE for %s', async (_label, text) => {
          (mockAxios.post as Mock).mockResolvedValue({ status: 200, data: Buffer.from(text) });

          const error = await manager().fetchPartyKeys(['party_1']).catch((e: unknown) => e);

          expect(error).toBeInstanceOf(CapsaraError);
          expect(error).toMatchObject({
            code: 'INVALID_RESPONSE',
            statusCode: 0,
            message: 'The server returned an unexpected party keys response body.',
          });
        });
      });
    });

    it('sends no request for an empty id list', async () => {
      const manager = new KeyManager('https://api.example.com', vi.fn().mockReturnValue('t'));

      await expect(manager.fetchPartyKeys([])).resolves.toEqual([]);
      expect(mockAxios.post).not.toHaveBeenCalled();
    });
  });
});

describe('readPartyKeysBody', () => {
  const records = [testPartyKey('party_1', 0), testPartyKey('party_2', 1)];
  const text = JSON.stringify({ parties: records });

  /** Runs the reader and returns what it throws; fails when it does not throw. */
  function thrown(body: unknown): unknown {
    try {
      readPartyKeysBody(body);
    } catch (error) {
      return error;
    }
    throw new Error('expected readPartyKeysBody to throw');
  }

  it('reads a body given as a Buffer', () => {
    expect(readPartyKeysBody(Buffer.from(text))).toEqual(records);
  });

  it('reads a body given as a string', () => {
    expect(readPartyKeysBody(text)).toEqual(records);
  });

  it('reads an empty parties list', () => {
    expect(readPartyKeysBody('{"parties":[]}')).toEqual([]);
  });

  it.each([
    ['bytes that are not valid UTF-8', Buffer.from([0x7b, 0x22, 0xff, 0x22, 0x3a, 0x31, 0x7d])],
    ['text cut off in the middle', text.slice(0, text.length - 10)],
    ['bytes cut off in the middle', Buffer.from(text.slice(0, text.length - 10))],
    ['a body that is not bytes or text', { parties: records }],
    ['a body that is null', null],
    ['text that is not an object', '[]'],
    ['an object without parties', '{"other":[]}'],
    ['an object whose parties is not an array', '{"parties":{}}'],
  ])('throws INVALID_RESPONSE for %s', (_label, body) => {
    const error = thrown(body);

    expect(error).toBeInstanceOf(CapsaraError);
    expect(error).toMatchObject({ code: 'INVALID_RESPONSE', statusCode: 0, message: INVALID_PARTY_KEYS_RESPONSE_MESSAGE });
  });

  it('refuses the whole response when it names one party twice, with identical records', () => {
    const error = thrown(JSON.stringify({ parties: [records[0], records[1], records[1]] }));

    expect(error).toBeInstanceOf(CapsaraError);
    expect(error).toMatchObject({ code: 'INVALID_RESPONSE', statusCode: 0, message: INVALID_PARTY_KEYS_RESPONSE_MESSAGE });
  });

  it('refuses the whole response when it names one party twice, with records that differ', () => {
    const other = { ...records[1], publicKeyBundle: testPartyKey('party_2', 2).publicKeyBundle };

    expect(thrown(JSON.stringify({ parties: [records[1], other] }))).toMatchObject({ code: 'INVALID_RESPONSE', statusCode: 0 });
    expect(thrown(JSON.stringify({ parties: [other, records[1]] }))).toMatchObject({ code: 'INVALID_RESPONSE', statusCode: 0 });
  });
});
