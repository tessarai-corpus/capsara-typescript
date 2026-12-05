/**
 * Tests for account-service.ts - Account management and key rotation
 * @file tests/unit/internal/services/account-service.test.ts
 */

import { describe, it, expect, vi, beforeEach, type Mock } from 'vitest';
import type { AxiosInstance, InternalAxiosRequestConfig } from 'axios';
import type { GeneratedKeyBundle } from '../../../../src/internal/crypto/key-generator.js';
import { SUITE_MESSAGES, UNPARSED_BODY, VALIDATION_MESSAGES } from '../../../../src/internal/crypto/suite.js';
import { testKeyBundle } from '../../../fixtures/key-bundles.js';

// Use vi.hoisted for mock functions
const { mockAxiosCreate, mockConfigureRetryInterceptor, mockGenerateKeyBundle } = vi.hoisted(() => ({
  mockAxiosCreate: vi.fn(),
  mockConfigureRetryInterceptor: vi.fn(),
  mockGenerateKeyBundle: vi.fn(),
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

// Mock key generation only; the fixtures use the real synchronous generator
vi.mock('../../../../src/internal/crypto/key-generator.js', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/internal/crypto/key-generator.js')>()),
  generateKeyBundle: mockGenerateKeyBundle,
}));

import { AccountClient } from '../../../../src/internal/services/account-service.js';

/** A key response body as the transport delivers it: unparsed bytes. */
function bytes(body: unknown): Buffer {
  return Buffer.from(JSON.stringify(body));
}

/** The key response the server sends for a key bundle. */
function keyResponse(keyBundle: GeneratedKeyBundle): { publicKeyBundle: GeneratedKeyBundle['publicKeyBundle']; publicKeyFingerprint: string } {
  return { publicKeyBundle: keyBundle.publicKeyBundle, publicKeyFingerprint: keyBundle.publicKeyFingerprint };
}

/** Key response text with one member name of the public key bundle written twice. */
function duplicateInsideBundle(keyBundle: GeneratedKeyBundle): string {
  return JSON.stringify(keyResponse(keyBundle)).replace('"suite":"CAPSARA-PQ1"', '"suite":"CAPSARA-PQ1","suite":"CAPSARA-PQ1"');
}

/** Key response text with one member name of the response itself written twice. */
function duplicateOutsideBundle(keyBundle: GeneratedKeyBundle): string {
  return `{"publicKeyFingerprint":"${keyBundle.publicKeyFingerprint}",${JSON.stringify(keyResponse(keyBundle)).slice(1)}`;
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

describe('AccountClient', () => {
  let mockAxios: ReturnType<typeof createMockAxiosInstance>;

  beforeEach(() => {
    vi.clearAllMocks();
    mockAxios = createMockAxiosInstance();
    mockAxiosCreate.mockReturnValue(mockAxios);
  });

  describe('constructor', () => {
    it('should create axios instance with base URL', () => {
      const getToken = vi.fn().mockReturnValue('test-token');

      new AccountClient('https://api.example.com', getToken);

      expect(mockAxiosCreate).toHaveBeenCalled();
      expect(mockConfigureRetryInterceptor).toHaveBeenCalled();
    });

    it('should accept custom timeout options', () => {
      const getToken = vi.fn().mockReturnValue(null);

      new AccountClient('https://api.example.com', getToken, {
        apiTimeout: 30000,
      });

      expect(mockAxiosCreate).toHaveBeenCalled();
    });

    it('should accept custom retry options', () => {
      const getToken = vi.fn().mockReturnValue(null);

      new AccountClient('https://api.example.com', getToken, undefined, {
        maxRetries: 5,
        baseDelay: 2000,
      });

      expect(mockConfigureRetryInterceptor).toHaveBeenCalledWith(
        mockAxios,
        expect.objectContaining({ maxRetries: 5, baseDelay: 2000 })
      );
    });

    it('should configure auth interceptor', () => {
      const getToken = vi.fn().mockReturnValue('test-token');

      new AccountClient('https://api.example.com', getToken);

      expect(mockAxios.interceptors.request.use).toHaveBeenCalled();
    });

    it('should add bearer token when available', () => {
      const getToken = vi.fn().mockReturnValue('my-auth-token');

      new AccountClient('https://api.example.com', getToken);

      // Get the interceptor callback
      const callback = mockAxios.interceptorCallbacks[0]!;
      const config = { headers: {} } as InternalAxiosRequestConfig;
      const result = callback(config);

      expect(result.headers.Authorization).toBe('Bearer my-auth-token');
    });

    it('should not add auth header when token is null', () => {
      const getToken = vi.fn().mockReturnValue(null);

      new AccountClient('https://api.example.com', getToken);

      // Get the interceptor callback
      const callback = mockAxios.interceptorCallbacks[0]!;
      const config = { headers: {} } as InternalAxiosRequestConfig;
      const result = callback(config);

      expect(result.headers.Authorization).toBeUndefined();
    });
  });

  describe('getCurrentPublicKey', () => {
    it('should fetch current public key', async () => {
      // Mock the API response shape (publicKeyFingerprint, not keyFingerprint)
      const keyBundle = testKeyBundle(0);
      const apiResponse = keyResponse(keyBundle);

      (mockAxios.get as Mock).mockResolvedValue({ data: bytes(apiResponse) });

      const getToken = vi.fn().mockReturnValue('test-token');
      const client = new AccountClient('https://api.example.com', getToken);

      const result = await client.getCurrentPublicKey();

      // SDK maps API response to PublicKeyInfo
      expect(result).toEqual({
        publicKeyBundle: keyBundle.publicKeyBundle,
        keyFingerprint: keyBundle.publicKeyFingerprint,
        createdAt: '',  // API does not return this
        isActive: true,
      });
      expect(mockAxios.get).toHaveBeenCalledWith('/api/account/key', UNPARSED_BODY);
    });

    it('should read the key response unparsed, as bytes', async () => {
      (mockAxios.get as Mock).mockResolvedValue({ data: bytes(keyResponse(testKeyBundle(0))) });
      const client = new AccountClient('https://api.example.com', () => 'test-token');

      await client.getCurrentPublicKey();

      const config = (mockAxios.get as Mock).mock.calls[0]?.[1] as typeof UNPARSED_BODY;
      expect(config.responseType).toBe('arraybuffer');
      expect(config.transformResponse.map((transform) => transform('{"a":1}'))).toEqual(['{"a":1}']);
    });

    it('should accept the key response as text', async () => {
      const keyBundle = testKeyBundle(0);
      (mockAxios.get as Mock).mockResolvedValue({ data: JSON.stringify(keyResponse(keyBundle)) });
      const client = new AccountClient('https://api.example.com', () => 'test-token');

      await expect(client.getCurrentPublicKey()).resolves.toMatchObject({ keyFingerprint: keyBundle.publicKeyFingerprint });
    });

    it('should return null when API returns a null publicKeyBundle', async () => {
      (mockAxios.get as Mock).mockResolvedValue({
        data: bytes({ publicKeyBundle: null, publicKeyFingerprint: null }),
      });

      const getToken = vi.fn().mockReturnValue('test-token');
      const client = new AccountClient('https://api.example.com', getToken);

      const result = await client.getCurrentPublicKey();

      expect(result).toBeNull();
    });

    it('should throw the server error instead of returning null', async () => {
      (mockAxios.get as Mock).mockRejectedValue({
        response: { status: 401, data: { error: { code: 'INVALID_TOKEN', message: 'Token expired' } } },
      });

      const getToken = vi.fn().mockReturnValue('test-token');
      const client = new AccountClient('https://api.example.com', getToken);

      await expect(client.getCurrentPublicKey()).rejects.toMatchObject({
        code: 'INVALID_TOKEN',
        statusCode: 401,
        message: 'Token expired',
      });
    });

    it('should throw NETWORK_ERROR when the API is unreachable', async () => {
      (mockAxios.get as Mock).mockRejectedValue({ request: {}, message: 'ECONNREFUSED' });

      const client = new AccountClient('https://api.example.com', () => 'test-token');

      await expect(client.getCurrentPublicKey()).rejects.toMatchObject({ code: 'NETWORK_ERROR', statusCode: 0 });
    });
  });

  describe('addPublicKey', () => {
    it('should add public key successfully', async () => {
      const keyBundle = testKeyBundle(0);
      const apiResponse = { ...keyResponse(keyBundle), message: 'Key added successfully' };

      (mockAxios.post as Mock).mockResolvedValue({ data: bytes(apiResponse) });

      const getToken = vi.fn().mockReturnValue('test-token');
      const client = new AccountClient('https://api.example.com', getToken);

      const result = await client.addPublicKey(keyBundle.publicKeyBundle, keyBundle.publicKeyFingerprint);

      expect(result.publicKeyBundle).toEqual(keyBundle.publicKeyBundle);
      expect(result.keyFingerprint).toBe(keyBundle.publicKeyFingerprint);
      expect(result.isActive).toBe(true);
      expect(mockAxios.post).toHaveBeenCalledWith(
        '/api/account/key',
        {
          publicKeyBundle: keyBundle.publicKeyBundle,
          publicKeyFingerprint: keyBundle.publicKeyFingerprint,
        },
        UNPARSED_BODY
      );
    });

    it('should include reason when provided', async () => {
      const keyBundle = testKeyBundle(0);

      (mockAxios.post as Mock).mockResolvedValue({ data: bytes(keyResponse(keyBundle)) });

      const getToken = vi.fn().mockReturnValue('test-token');
      const client = new AccountClient('https://api.example.com', getToken);

      await client.addPublicKey(keyBundle.publicKeyBundle, keyBundle.publicKeyFingerprint, 'Scheduled key rotation');

      expect(mockAxios.post).toHaveBeenCalledWith(
        '/api/account/key',
        {
          publicKeyBundle: keyBundle.publicKeyBundle,
          publicKeyFingerprint: keyBundle.publicKeyFingerprint,
          reason: 'Scheduled key rotation',
        },
        UNPARSED_BODY
      );
    });

    it('should throw CapsaraAccountError on API error', async () => {
      // The error body of an unparsed request arrives as bytes too
      const axiosError = {
        response: {
          status: 400,
          data: bytes({ error: { code: 'INVALID_PUBLIC_KEY', message: SUITE_MESSAGES.INVALID_PUBLIC_KEY } }),
        },
        isAxiosError: true,
      };

      (mockAxios.post as Mock).mockRejectedValue(axiosError);

      const getToken = vi.fn().mockReturnValue('test-token');
      const client = new AccountClient('https://api.example.com', getToken);
      const keyBundle = testKeyBundle(0);

      await expect(
        client.addPublicKey(keyBundle.publicKeyBundle, keyBundle.publicKeyFingerprint)
      ).rejects.toMatchObject({
        name: 'CapsaraAccountError',
        code: 'INVALID_PUBLIC_KEY',
        statusCode: 400,
        message: SUITE_MESSAGES.INVALID_PUBLIC_KEY,
      });
    });

    it('should surface the server refusing a fingerprint that is not the bundle\'s', async () => {
      (mockAxios.post as Mock).mockRejectedValue({
        response: {
          status: 400,
          data: bytes({ error: { code: 'FINGERPRINT_MISMATCH', message: SUITE_MESSAGES.FINGERPRINT_MISMATCH } }),
        },
      });
      const client = new AccountClient('https://api.example.com', () => 'test-token');

      await expect(
        client.addPublicKey(testKeyBundle(0).publicKeyBundle, testKeyBundle(1).publicKeyFingerprint)
      ).rejects.toMatchObject({ code: 'FINGERPRINT_MISMATCH', statusCode: 400 });
    });
  });

  describe('getKeyHistory', () => {
    it('should fetch key history', async () => {
      // Mock the API response shape (keyHistory array with rotatedAt/rotatedBy)
      const apiResponse = {
        keyHistory: [
          {
            keyFingerprint: 'SHA256:key1',
            rotatedAt: '2024-01-15T10:30:00Z',
            rotatedBy: 'party_abc',
            envelopesAffected: 5,
          },
          {
            keyFingerprint: 'SHA256:key2',
            rotatedAt: '2024-01-01T10:30:00Z',
            rotatedBy: 'party_abc',
            reason: 'Scheduled rotation',
            envelopesAffected: 3,
          },
        ],
        total: 2,
      };

      (mockAxios.get as Mock).mockResolvedValue({ data: apiResponse });

      const getToken = vi.fn().mockReturnValue('test-token');
      const client = new AccountClient('https://api.example.com', getToken);

      const result = await client.getKeyHistory();

      expect(result).toEqual([
        {
          keyFingerprint: 'SHA256:key1',
          rotatedAt: '2024-01-15T10:30:00Z',
          rotatedBy: 'party_abc',
          envelopesAffected: 5,
        },
        {
          keyFingerprint: 'SHA256:key2',
          rotatedAt: '2024-01-01T10:30:00Z',
          rotatedBy: 'party_abc',
          reason: 'Scheduled rotation',
          envelopesAffected: 3,
        },
      ]);
      expect(result[0]).not.toHaveProperty('reason');
      expect(result[0]).not.toHaveProperty('publicKey');
      expect(mockAxios.get).toHaveBeenCalledWith('/api/account/key/history');
    });

    it('should return an empty list when the API has no history', async () => {
      (mockAxios.get as Mock).mockResolvedValue({ data: { keyHistory: [], total: 0 } });
      const client = new AccountClient('https://api.example.com', vi.fn().mockReturnValue('t'));

      await expect(client.getKeyHistory()).resolves.toEqual([]);
    });

    it('should drop a null reason and keep nothing beyond the API fields', async () => {
      (mockAxios.get as Mock).mockResolvedValue({
        data: {
          keyHistory: [{ keyFingerprint: 'aa', rotatedAt: '2026-01-01T00:00:00Z', rotatedBy: 'party_x', reason: null, envelopesAffected: 0, extra: 'x' }],
          total: 1,
        },
      });
      const client = new AccountClient('https://api.example.com', vi.fn().mockReturnValue('t'));

      await expect(client.getKeyHistory()).resolves.toEqual([
        { keyFingerprint: 'aa', rotatedAt: '2026-01-01T00:00:00Z', rotatedBy: 'party_x', envelopesAffected: 0 },
      ]);
    });

    it('should throw the server error instead of returning an empty list', async () => {
      (mockAxios.get as Mock).mockRejectedValue({
        response: { status: 500, data: 'Internal Server Error' },
      });

      const getToken = vi.fn().mockReturnValue('test-token');
      const client = new AccountClient('https://api.example.com', getToken);

      await expect(client.getKeyHistory()).rejects.toMatchObject({
        code: 'HTTP_500',
        statusCode: 500,
        message: 'Internal Server Error',
      });
    });
  });

  describe('rotateKey', () => {
    it('should generate a key bundle and register its public key bundle', async () => {
      const keyBundle = testKeyBundle(0);

      mockGenerateKeyBundle.mockResolvedValue(keyBundle);

      (mockAxios.post as Mock).mockResolvedValue({ data: bytes(keyResponse(keyBundle)) });

      const getToken = vi.fn().mockReturnValue('test-token');
      const client = new AccountClient('https://api.example.com', getToken);

      const result = await client.rotateKey();

      expect(result.keyBundle).toBe(keyBundle);
      expect(result.serverInfo.publicKeyBundle).toEqual(keyBundle.publicKeyBundle);
      expect(result.serverInfo.keyFingerprint).toBe(keyBundle.publicKeyFingerprint);
      expect(result.serverInfo.isActive).toBe(true);
      expect(mockGenerateKeyBundle).toHaveBeenCalled();
      expect(mockAxios.post).toHaveBeenCalledWith(
        '/api/account/key',
        {
          publicKeyBundle: keyBundle.publicKeyBundle,
          publicKeyFingerprint: keyBundle.publicKeyFingerprint,
        },
        UNPARSED_BODY
      );
    });

    it('should never send the private key bundle', async () => {
      const keyBundle = testKeyBundle(0);
      mockGenerateKeyBundle.mockResolvedValue(keyBundle);
      (mockAxios.post as Mock).mockResolvedValue({ data: bytes(keyResponse(keyBundle)) });
      const client = new AccountClient('https://api.example.com', () => 'test-token');

      await client.rotateKey({ reason: 'scheduled' });

      const sent = JSON.stringify((mockAxios.post as Mock).mock.calls[0]?.[1]);
      const privateBundle = JSON.parse(keyBundle.privateKeyBundle) as Record<string, string>;
      expect(Object.keys(JSON.parse(sent) as object).sort()).toEqual(['publicKeyBundle', 'publicKeyFingerprint', 'reason']);
      for (const name of ['mlKem1024Seed', 'ecdhP384PrivateKey', 'mlDsa87Seed', 'ecdsaP384PrivateKey']) {
        expect(privateBundle[name]).toEqual(expect.any(String));
        expect(sent).not.toContain(privateBundle[name]);
      }
    });

    describe('key bundle hand-off', () => {
      const keyBundle = testKeyBundle(1);

      it('hands the new key bundle to the caller before registering it', async () => {
        mockGenerateKeyBundle.mockResolvedValue(keyBundle);
        const order: string[] = [];
        const onKeyBundleGenerated = vi.fn(async () => { order.push('callback'); });
        (mockAxios.post as Mock).mockImplementation(async () => {
          order.push('post');
          return { data: bytes(keyResponse(keyBundle)) };
        });
        const client = new AccountClient('https://api.example.com', vi.fn().mockReturnValue('t'));

        const result = await client.rotateKey({ onKeyBundleGenerated, reason: 'scheduled' });

        expect(onKeyBundleGenerated).toHaveBeenCalledWith(keyBundle);
        expect(order).toEqual(['callback', 'post']);
        expect(mockAxios.post).toHaveBeenCalledWith(
          '/api/account/key',
          {
            publicKeyBundle: keyBundle.publicKeyBundle,
            publicKeyFingerprint: keyBundle.publicKeyFingerprint,
            reason: 'scheduled',
          },
          UNPARSED_BODY
        );
        expect(result.keyBundle).toBe(keyBundle);
      });

      it('has already handed over the key bundle when registration fails', async () => {
        mockGenerateKeyBundle.mockResolvedValue(keyBundle);
        (mockAxios.post as Mock).mockRejectedValue(Object.assign(new Error('socket hang up'), { request: {} }));
        const onKeyBundleGenerated = vi.fn();
        const client = new AccountClient('https://api.example.com', vi.fn().mockReturnValue('t'));

        await expect(client.rotateKey({ onKeyBundleGenerated })).rejects.toMatchObject({ code: 'NETWORK_ERROR' });
        expect(onKeyBundleGenerated).toHaveBeenCalledWith(keyBundle);
      });

      it('does not register the key when the caller cannot keep it', async () => {
        mockGenerateKeyBundle.mockResolvedValue(keyBundle);
        const client = new AccountClient('https://api.example.com', vi.fn().mockReturnValue('t'));

        await expect(client.rotateKey({ onKeyBundleGenerated: () => { throw new Error('vault unavailable'); } }))
          .rejects.toThrow('vault unavailable');
        expect(mockAxios.post).not.toHaveBeenCalled();
      });
    });

    it('should propagate key generation errors', async () => {
      mockGenerateKeyBundle.mockRejectedValue(new Error('Key generation failed'));

      const getToken = vi.fn().mockReturnValue('test-token');
      const client = new AccountClient('https://api.example.com', getToken);

      await expect(client.rotateKey()).rejects.toThrow('Key generation failed');
    });

    it('should propagate API errors from addPublicKey', async () => {
      mockGenerateKeyBundle.mockResolvedValue(testKeyBundle(0));

      const axiosError = {
        response: {
          status: 401,
          data: bytes({ error: { code: 'UNAUTHORIZED', message: 'Not authenticated' } }),
        },
        isAxiosError: true,
      };

      (mockAxios.post as Mock).mockRejectedValue(axiosError);

      const getToken = vi.fn().mockReturnValue('test-token');
      const client = new AccountClient('https://api.example.com', getToken);

      await expect(client.rotateKey()).rejects.toMatchObject({ code: 'UNAUTHORIZED', statusCode: 401, message: 'Not authenticated' });
    });
  });

  describe('unexpected 2xx bodies', () => {
    const invalidResponse = { name: 'CapsaraAccountError', code: 'INVALID_RESPONSE', statusCode: 0 };
    const nonObjectBodies: Array<[string, unknown]> = [
      ['HTML text', '<html>proxy</html>'],
      ['an empty body', ''],
      ['JSON null', null],
      ['an array', [{ publicKeyBundle: {} }]],
      ['a number', 42],
    ];

    /** The key endpoints are read unparsed: the same bodies as the bytes or text that arrive, and a body the transport parsed. */
    const unusableKeyBodies: Array<[string, unknown]> = [
      ['HTML text', '<html>proxy</html>'],
      ['HTML bytes', Buffer.from('<html>proxy</html>')],
      ['an empty body', ''],
      ['empty bytes', Buffer.alloc(0)],
      ['JSON null text', 'null'],
      ['a JSON array', Buffer.from('[{"publicKeyBundle":{}}]')],
      ['a JSON number', Buffer.from('42')],
      ['a JSON string', Buffer.from('"key"')],
      ['a body that is not bytes or text', null],
      ['a body the transport already parsed', keyResponse(testKeyBundle(0))],
    ];

    it.each(unusableKeyBodies)('getCurrentPublicKey throws INVALID_RESPONSE for %s', async (_label, body) => {
      (mockAxios.get as Mock).mockResolvedValue({ status: 200, data: body });
      const client = new AccountClient('https://api.example.com', () => 'token');

      await expect(client.getCurrentPublicKey()).rejects.toMatchObject(invalidResponse);
    });

    it.each(unusableKeyBodies)('addPublicKey throws INVALID_RESPONSE for %s', async (_label, body) => {
      (mockAxios.post as Mock).mockResolvedValue({ status: 200, data: body });
      const client = new AccountClient('https://api.example.com', () => 'token');
      const keyBundle = testKeyBundle(0);

      await expect(client.addPublicKey(keyBundle.publicKeyBundle, keyBundle.publicKeyFingerprint)).rejects.toMatchObject(invalidResponse);
    });

    describe('a member name written twice in a key response', () => {
      const insideBundle = { name: 'CapsaraAccountError', code: 'INVALID_PUBLIC_KEY', statusCode: 0, message: SUITE_MESSAGES.INVALID_PUBLIC_KEY };
      const outsideBundle = { name: 'CapsaraAccountError', code: 'VALIDATION_ERROR', statusCode: 0, message: VALIDATION_MESSAGES.duplicateMember };
      const keyBundle = testKeyBundle(0);
      const asBytesAndText = (text: string): Array<[string, Buffer | string]> => [['bytes', Buffer.from(text)], ['text', text]];

      it('the fixtures hold a duplicate that JSON.parse would silently resolve', () => {
        expect(() => JSON.parse(duplicateInsideBundle(keyBundle)) as unknown).not.toThrow();
        expect(() => JSON.parse(duplicateOutsideBundle(keyBundle)) as unknown).not.toThrow();
        expect(duplicateInsideBundle(keyBundle).match(/"suite"/g)).toHaveLength(2);
        expect(duplicateOutsideBundle(keyBundle).match(/"publicKeyFingerprint"/g)).toHaveLength(2);
      });

      it.each(asBytesAndText(duplicateInsideBundle(keyBundle)))(
        'getCurrentPublicKey refuses one inside publicKeyBundle with INVALID_PUBLIC_KEY (%s)',
        async (_form, body) => {
          (mockAxios.get as Mock).mockResolvedValue({ status: 200, data: body });
          const client = new AccountClient('https://api.example.com', () => 'token');

          await expect(client.getCurrentPublicKey()).rejects.toMatchObject(insideBundle);
        }
      );

      it.each(asBytesAndText(duplicateOutsideBundle(keyBundle)))(
        'getCurrentPublicKey refuses one outside publicKeyBundle with VALIDATION_ERROR (%s)',
        async (_form, body) => {
          (mockAxios.get as Mock).mockResolvedValue({ status: 200, data: body });
          const client = new AccountClient('https://api.example.com', () => 'token');

          await expect(client.getCurrentPublicKey()).rejects.toMatchObject(outsideBundle);
        }
      );

      it.each(asBytesAndText(duplicateInsideBundle(keyBundle)))(
        'addPublicKey refuses one inside publicKeyBundle with INVALID_PUBLIC_KEY (%s)',
        async (_form, body) => {
          (mockAxios.post as Mock).mockResolvedValue({ status: 200, data: body });
          const client = new AccountClient('https://api.example.com', () => 'token');

          await expect(client.addPublicKey(keyBundle.publicKeyBundle, keyBundle.publicKeyFingerprint)).rejects.toMatchObject(insideBundle);
        }
      );

      it.each(asBytesAndText(duplicateOutsideBundle(keyBundle)))(
        'addPublicKey refuses one outside publicKeyBundle with VALIDATION_ERROR (%s)',
        async (_form, body) => {
          (mockAxios.post as Mock).mockResolvedValue({ status: 200, data: body });
          const client = new AccountClient('https://api.example.com', () => 'token');

          await expect(client.addPublicKey(keyBundle.publicKeyBundle, keyBundle.publicKeyFingerprint)).rejects.toMatchObject(outsideBundle);
        }
      );

      it('rotateKey refuses a duplicate in the registration response after the key bundle callback', async () => {
        mockGenerateKeyBundle.mockResolvedValue(keyBundle);
        (mockAxios.post as Mock).mockResolvedValue({ status: 200, data: Buffer.from(duplicateInsideBundle(keyBundle)) });
        const onKeyBundleGenerated = vi.fn();
        const client = new AccountClient('https://api.example.com', () => 'token');

        await expect(client.rotateKey({ onKeyBundleGenerated })).rejects.toMatchObject(insideBundle);
        expect(onKeyBundleGenerated).toHaveBeenCalledWith(keyBundle);
      });

      it('refuses key response bytes that are not valid UTF-8 with INVALID_RESPONSE', async () => {
        (mockAxios.get as Mock).mockResolvedValue({ status: 200, data: Buffer.from([0x7b, 0x22, 0xff, 0x22, 0x3a, 0x31, 0x7d]) });
        const client = new AccountClient('https://api.example.com', () => 'token');

        await expect(client.getCurrentPublicKey()).rejects.toMatchObject({
          name: 'CapsaraAccountError',
          code: 'INVALID_RESPONSE',
          statusCode: 0,
          message: 'The server returned an unexpected response body.',
        });
      });

      it('refuses an escaped unpaired surrogate outside publicKeyBundle with VALIDATION_ERROR and the not-well-formed message', async () => {
        (mockAxios.get as Mock).mockResolvedValue({ status: 200, data: Buffer.from('{"note":"\\ud800"}') });
        const client = new AccountClient('https://api.example.com', () => 'token');

        await expect(client.getCurrentPublicKey()).rejects.toMatchObject({
          name: 'CapsaraAccountError',
          code: 'VALIDATION_ERROR',
          statusCode: 0,
          message: VALIDATION_MESSAGES.notWellFormed,
        });
      });
    });

    describe('a key response nested deeper than 64 levels', () => {
      const keyBundle = testKeyBundle(0);
      const deep = `${'['.repeat(65)}${']'.repeat(65)}`;
      // A duplicate member that comes before the point where the text gets too deep
      const duplicateThenDeep = `{"a":1,"a":2,"x":${deep}}`;
      const notJson = { name: 'CapsaraAccountError', code: 'INVALID_RESPONSE', statusCode: 0 };

      it.each([
        ['65 open arrays', deep],
        ['a duplicate followed by 65 open arrays', duplicateThenDeep],
        ['65 open arrays inside publicKeyBundle', `{"publicKeyBundle":{"x":${deep}}}`],
      ])('getCurrentPublicKey is not JSON: INVALID_RESPONSE for %s', async (_label, text) => {
        (mockAxios.get as Mock).mockResolvedValue({ status: 200, data: Buffer.from(text) });
        const client = new AccountClient('https://api.example.com', () => 'token');

        await expect(client.getCurrentPublicKey()).rejects.toMatchObject(notJson);
      });

      it('addPublicKey is not JSON: INVALID_RESPONSE', async () => {
        (mockAxios.post as Mock).mockResolvedValue({ status: 200, data: Buffer.from(`{"publicKeyBundle":{"x":${deep}}}`) });
        const client = new AccountClient('https://api.example.com', () => 'token');

        await expect(client.addPublicKey(keyBundle.publicKeyBundle, keyBundle.publicKeyFingerprint)).rejects.toMatchObject(notJson);
      });
    });

    it.each(nonObjectBodies)('getKeyHistory throws INVALID_RESPONSE for %s', async (_label, body) => {
      (mockAxios.get as Mock).mockResolvedValue({ status: 200, data: body });
      const client = new AccountClient('https://api.example.com', () => 'token');

      await expect(client.getKeyHistory()).rejects.toMatchObject(invalidResponse);
    });

    it.each([
      ['publicKeyBundle null', { publicKeyBundle: null, publicKeyFingerprint: null }],
      ['publicKeyBundle empty', { publicKeyBundle: '', publicKeyFingerprint: '' }],
      ['publicKeyBundle missing', {}],
    ])('getCurrentPublicKey returns null for an object with %s', async (_label, body) => {
      (mockAxios.get as Mock).mockResolvedValue({ status: 200, data: bytes(body) });
      const client = new AccountClient('https://api.example.com', () => 'token');

      await expect(client.getCurrentPublicKey()).resolves.toBeNull();
    });

    it.each([
      ['missing', {}],
      ['null', { envelopesAffected: null }],
    ])('getKeyHistory returns envelopesAffected null when it is %s', async (_label, extra) => {
      (mockAxios.get as Mock).mockResolvedValue({
        status: 200,
        data: { keyHistory: [{ keyFingerprint: 'aa', rotatedAt: '2026-01-01T00:00:00Z', rotatedBy: 'party_x', ...extra }] },
      });
      const client = new AccountClient('https://api.example.com', () => 'token');

      const [entry] = await client.getKeyHistory();

      expect(entry).toStrictEqual({ keyFingerprint: 'aa', rotatedAt: '2026-01-01T00:00:00Z', rotatedBy: 'party_x', envelopesAffected: null });
    });

    it('getKeyHistory keeps envelopesAffected 0 as 0', async () => {
      (mockAxios.get as Mock).mockResolvedValue({
        status: 200,
        data: { keyHistory: [{ keyFingerprint: 'aa', rotatedAt: 'x', rotatedBy: 'p', envelopesAffected: 0 }] },
      });
      const client = new AccountClient('https://api.example.com', () => 'token');

      await expect(client.getKeyHistory()).resolves.toMatchObject([{ envelopesAffected: 0 }]);
    });

    it('getKeyHistory returns an empty list for an object without keyHistory', async () => {
      (mockAxios.get as Mock).mockResolvedValue({ status: 200, data: { total: 0 } });
      const client = new AccountClient('https://api.example.com', () => 'token');

      await expect(client.getKeyHistory()).resolves.toEqual([]);
    });

    it('rotateKey fails with INVALID_RESPONSE after the key bundle callback when the body is unusable', async () => {
      const keyBundle = testKeyBundle(0);
      mockGenerateKeyBundle.mockResolvedValue(keyBundle);
      (mockAxios.post as Mock).mockResolvedValue({ status: 200, data: 'not json' });
      const onKeyBundleGenerated = vi.fn();
      const client = new AccountClient('https://api.example.com', () => 'token');

      await expect(client.rotateKey({ onKeyBundleGenerated })).rejects.toMatchObject(invalidResponse);
      expect(onKeyBundleGenerated).toHaveBeenCalledWith(keyBundle);
    });
  });
});
