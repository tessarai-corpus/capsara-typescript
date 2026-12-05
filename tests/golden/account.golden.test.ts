/// <reference types="vitest/globals" />
/**
 * Golden Unit Tests - Account Operations
 * Tests null on error (getCurrentPublicKey), empty on error (getKeyHistory),
 * private key bundle never sent, fingerprint SHA-256 match.
 */

import * as crypto from 'crypto';
import type { AxiosInstance, InternalAxiosRequestConfig } from 'axios';

const { mockAxiosCreate } = vi.hoisted(() => ({
  mockAxiosCreate: vi.fn(),
}));

vi.mock('axios', () => ({
  default: {
    create: mockAxiosCreate,
  },
}));

vi.mock('../../src/internal/config/http-client.js', () => ({
  createAxiosConfig: vi.fn().mockReturnValue({}),
  configureRetryInterceptor: vi.fn(),
  DEFAULT_TIMEOUT_CONFIG: {
    apiTimeout: 60000,
    uploadTimeout: 120000,
    downloadTimeout: 30000,
    requestTimeout: 30000,
    maxSockets: 50,
    keepAlive: true,
  },
}));

import { AccountClient } from '../../src/internal/services/account-service.js';
import { calculateKeyFingerprint } from '../../src/internal/crypto/key-generator.js';
import { SUITE_MESSAGES, SuiteError, UNPARSED_BODY } from '../../src/internal/crypto/suite.js';
import { testKeyBundle } from '../fixtures/key-bundles.js';

/** A key response body as the transport delivers it: unparsed bytes. */
function bytes(body: unknown): Buffer {
  return Buffer.from(JSON.stringify(body));
}

function createMockAxiosInstance(): AxiosInstance {
  const interceptorCallbacks: Array<(config: InternalAxiosRequestConfig) => InternalAxiosRequestConfig> = [];

  return {
    get: vi.fn(),
    post: vi.fn(),
    interceptors: {
      request: {
        use: vi.fn((fn: (config: InternalAxiosRequestConfig) => InternalAxiosRequestConfig) => {
          interceptorCallbacks.push(fn);
        }),
      },
      response: { use: vi.fn() },
    },
  } as unknown as AxiosInstance;
}

describe('Golden: Account', () => {
  let client: AccountClient;
  let mockInstance: AxiosInstance;

  beforeEach(() => {
    vi.clearAllMocks();
    mockInstance = createMockAxiosInstance();
    mockAxiosCreate.mockReturnValue(mockInstance);
    client = new AccountClient('https://api.example.com', () => 'test-token');
  });

  it('should return null only when the account has no key', async () => {
    (mockInstance.get as ReturnType<typeof vi.fn>).mockResolvedValueOnce({
      data: bytes({ publicKeyBundle: null, publicKeyFingerprint: null, message: 'No public key' }),
    });

    expect(await client.getCurrentPublicKey()).toBeNull();
  });

  it('should throw on error when getting current public key', async () => {
    (mockInstance.get as ReturnType<typeof vi.fn>).mockRejectedValueOnce({
      response: { status: 503, data: bytes({ error: { code: 'SERVICE_UNAVAILABLE', message: 'Busy', retryAfter: 2 } }) },
    });

    await expect(client.getCurrentPublicKey()).rejects.toMatchObject({
      name: 'CapsaraAccountError',
      code: 'SERVICE_UNAVAILABLE',
      statusCode: 503,
      retryAfter: 2,
    });
  });

  it('should throw on error when getting key history', async () => {
    (mockInstance.get as ReturnType<typeof vi.fn>).mockRejectedValueOnce(new Error('Server error'));

    await expect(client.getKeyHistory()).rejects.toMatchObject({
      name: 'CapsaraAccountError',
      code: 'ACCOUNT_ERROR',
      message: 'Server error',
    });
  });

  it('should never send the private key bundle to the server via addPublicKey', async () => {
    const keyBundle = testKeyBundle(0);

    (mockInstance.post as ReturnType<typeof vi.fn>).mockResolvedValueOnce({
      data: bytes({
        publicKeyBundle: keyBundle.publicKeyBundle,
        publicKeyFingerprint: keyBundle.publicKeyFingerprint,
      }),
    });

    await client.addPublicKey(keyBundle.publicKeyBundle, keyBundle.publicKeyFingerprint, 'routine rotation');

    const postCallArgs = (mockInstance.post as ReturnType<typeof vi.fn>).mock.calls[0];
    const requestBody = postCallArgs?.[1] as Record<string, unknown>;
    const sent = JSON.stringify(requestBody);

    // Verify no member of the private key bundle is in the request body
    const privateBundle = JSON.parse(keyBundle.privateKeyBundle) as Record<string, string>;
    expect(Object.keys(requestBody).sort()).toEqual(['publicKeyBundle', 'publicKeyFingerprint', 'reason']);
    for (const name of ['mlKem1024Seed', 'ecdhP384PrivateKey', 'mlDsa87Seed', 'ecdsaP384PrivateKey']) {
      expect(privateBundle[name], name).toEqual(expect.any(String));
      expect(sent, name).not.toContain(privateBundle[name]);
      expect(sent, name).not.toContain(name);
    }
    expect(sent).not.toContain('capsara-private-key-bundle');

    // Verify the public key bundle IS in the request body, and the response is read unparsed
    expect(requestBody.publicKeyBundle).toEqual(keyBundle.publicKeyBundle);
    expect(requestBody.publicKeyFingerprint).toBe(keyBundle.publicKeyFingerprint);
    expect(postCallArgs?.[2]).toBe(UNPARSED_BODY);
  });

  it('should fingerprint the four public keys of a bundle with the two-level SHA-256, independent of member order', () => {
    const { publicKeyBundle, publicKeyFingerprint } = testKeyBundle(0);
    // The fingerprint rule: encHash and sigHash are SHA-256 over a label and two raw keys, and the
    // fingerprint is SHA-256 over a label and the two raw hashes; every part has a 2-byte big-endian length
    const lengthPrefixed = (value: Buffer): Buffer => {
      const length = Buffer.alloc(2);
      length.writeUInt16BE(value.length);
      return Buffer.concat([length, value]);
    };
    const sha256 = (...parts: Buffer[]): Buffer => crypto.createHash('sha256').update(Buffer.concat(parts)).digest();
    const encHash = sha256(
      lengthPrefixed(Buffer.from('CAPSARA-PQ1-BUNDLE-ENC', 'utf-8')),
      lengthPrefixed(Buffer.from(publicKeyBundle.mlKem1024PublicKey, 'base64url')),
      lengthPrefixed(Buffer.from(publicKeyBundle.ecdhP384PublicKey, 'base64url'))
    );
    const sigHash = sha256(
      lengthPrefixed(Buffer.from('CAPSARA-PQ1-BUNDLE-SIG', 'utf-8')),
      lengthPrefixed(Buffer.from(publicKeyBundle.mlDsa87PublicKey, 'base64url')),
      lengthPrefixed(Buffer.from(publicKeyBundle.ecdsaP384PublicKey, 'base64url'))
    );
    const expected = sha256(
      lengthPrefixed(Buffer.from('CAPSARA-PQ1-BUNDLE', 'utf-8')),
      lengthPrefixed(encHash),
      lengthPrefixed(sigHash)
    ).toString('hex');
    const reordered = Object.fromEntries(Object.entries(publicKeyBundle).reverse());

    expect(publicKeyFingerprint).toMatch(/^[0-9a-f]{64}$/);
    expect(calculateKeyFingerprint(publicKeyBundle)).toBe(expected);
    expect(publicKeyFingerprint).toBe(expected);
    expect(calculateKeyFingerprint(reordered)).toBe(expected);
    expect(calculateKeyFingerprint(JSON.parse(JSON.stringify(publicKeyBundle)))).toBe(expected);
    expect(calculateKeyFingerprint(testKeyBundle(1).publicKeyBundle)).not.toBe(expected);
  });

  it('should refuse to fingerprint anything that is not a public key bundle', () => {
    const notBundles: unknown[] = [
      '-----BEGIN PUBLIC KEY-----\nMOCK\n-----END PUBLIC KEY-----',
      JSON.stringify(testKeyBundle(0).publicKeyBundle),
      { ...testKeyBundle(0).publicKeyBundle, suite: 'RSA-4096' },
      { ...testKeyBundle(0).publicKeyBundle, extra: 'member' },
      null,
    ];
    for (const value of notBundles) {
      let thrown: unknown;
      try {
        calculateKeyFingerprint(value);
      } catch (error) {
        thrown = error;
      }
      expect(thrown).toBeInstanceOf(SuiteError);
      expect(thrown).toMatchObject({ code: 'INVALID_PUBLIC_KEY', message: SUITE_MESSAGES.INVALID_PUBLIC_KEY });
    }
  });

  it('should return current public key info on success', async () => {
    // Mock the API response shape (publicKeyFingerprint, not keyFingerprint)
    const keyBundle = testKeyBundle(0);
    const apiResponse = {
      publicKeyBundle: keyBundle.publicKeyBundle,
      publicKeyFingerprint: keyBundle.publicKeyFingerprint,
    };
    (mockInstance.get as ReturnType<typeof vi.fn>).mockResolvedValueOnce({ data: bytes(apiResponse) });

    const result = await client.getCurrentPublicKey();

    // SDK maps API response to PublicKeyInfo
    expect(result).toEqual({
      publicKeyBundle: keyBundle.publicKeyBundle,
      keyFingerprint: keyBundle.publicKeyFingerprint,
      createdAt: '',
      isActive: true,
    });
    expect(mockInstance.get).toHaveBeenCalledWith('/api/account/key', UNPARSED_BODY);
  });

  it('should refuse a key response that states a member name twice', async () => {
    const keyBundle = testKeyBundle(0);
    const text = JSON.stringify({ publicKeyBundle: keyBundle.publicKeyBundle, publicKeyFingerprint: keyBundle.publicKeyFingerprint });
    const insideBundle = text.replace('"suite":"CAPSARA-PQ1"', '"suite":"CAPSARA-PQ1","suite":"CAPSARA-PQ1"');
    const outsideBundle = `{"publicKeyFingerprint":"${keyBundle.publicKeyFingerprint}",${text.slice(1)}`;

    (mockInstance.get as ReturnType<typeof vi.fn>).mockResolvedValueOnce({ data: Buffer.from(insideBundle) });
    await expect(client.getCurrentPublicKey()).rejects.toMatchObject({ name: 'CapsaraAccountError', code: 'INVALID_PUBLIC_KEY', statusCode: 0 });

    (mockInstance.get as ReturnType<typeof vi.fn>).mockResolvedValueOnce({ data: Buffer.from(outsideBundle) });
    await expect(client.getCurrentPublicKey()).rejects.toMatchObject({ name: 'CapsaraAccountError', code: 'VALIDATION_ERROR', statusCode: 0 });
  });
});
