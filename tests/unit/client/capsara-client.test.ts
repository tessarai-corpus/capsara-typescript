/**
 * Tests for capsara-client.ts - Capsara SDK Client
 * @file tests/unit/client/capsara-client.test.ts
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import type { AxiosInstance, InternalAxiosRequestConfig, AxiosResponse } from 'axios';
import type { SystemLimits, AuthResponse, EncryptedFile } from '../../../src/types/index.js';
import type { DecryptedCapsa } from '../../../src/internal/decryptor/capsa-decryptor.js';
import type { LoadedPrivateKeyBundle } from '../../../src/internal/crypto/key-generator.js';
import { SUITE_MESSAGES } from '../../../src/internal/crypto/suite.js';
import { testKeyBundle } from '../../fixtures/key-bundles.js';

// Use vi.hoisted for mock functions
const {
  mockAxiosCreate,
  mockConfigureRetryInterceptor,
  mockAuthServiceLogin,
  mockAuthServiceLogout,
  mockAuthServiceGetToken,
  mockAuthServiceSetToken,
  mockAuthServiceIsAuthenticated,
  mockAuthServiceCanRefresh,
  mockAuthServiceRefresh,
  mockAuthServiceGetLastRefreshError,
  mockKeyManagerFetchPartyKeys,
  mockLimitsManagerGetLimits,
  mockLimitsManagerClearCache,
  mockAccountClientGetCurrentPublicKey,
  mockAccountClientAddPublicKey,
  mockAccountClientGetKeyHistory,
  mockAccountClientRotateKey,
  mockCapsaServiceGetCapsa,
  mockCapsaServiceGetDecryptedCapsa,
  mockCapsaServiceListCapsas,
  mockCapsaServiceDeleteCapsa,
  mockDownloadServiceDownloadAndDecryptFile,
  mockUploadServiceSendCapsas,
  mockAuditServiceGetAuditEntries,
  mockAuditServiceCreateAuditEntry,
  mockDecryptedCapsaCacheSet,
  mockDecryptedCapsaCacheClear,
  mockDecryptedCapsaCacheClearAll,
  mockDecryptedCapsaCacheGetMasterKey,
  mockDecryptedCapsaCacheGetFileMetadata,
  mockGenerateKeyBundle,
} = vi.hoisted(() => ({
  mockAxiosCreate: vi.fn(),
  mockConfigureRetryInterceptor: vi.fn(),
  mockAuthServiceLogin: vi.fn(),
  mockAuthServiceLogout: vi.fn(),
  mockAuthServiceGetToken: vi.fn(),
  mockAuthServiceSetToken: vi.fn(),
  mockAuthServiceIsAuthenticated: vi.fn(),
  mockAuthServiceCanRefresh: vi.fn(),
  mockAuthServiceRefresh: vi.fn(),
  mockAuthServiceGetLastRefreshError: vi.fn(),
  mockKeyManagerFetchPartyKeys: vi.fn(),
  mockLimitsManagerGetLimits: vi.fn(),
  mockLimitsManagerClearCache: vi.fn(),
  mockAccountClientGetCurrentPublicKey: vi.fn(),
  mockAccountClientAddPublicKey: vi.fn(),
  mockAccountClientGetKeyHistory: vi.fn(),
  mockAccountClientRotateKey: vi.fn(),
  mockCapsaServiceGetCapsa: vi.fn(),
  mockCapsaServiceGetDecryptedCapsa: vi.fn(),
  mockCapsaServiceListCapsas: vi.fn(),
  mockCapsaServiceDeleteCapsa: vi.fn(),
  mockDownloadServiceDownloadAndDecryptFile: vi.fn(),
  mockUploadServiceSendCapsas: vi.fn(),
  mockAuditServiceGetAuditEntries: vi.fn(),
  mockAuditServiceCreateAuditEntry: vi.fn(),
  mockDecryptedCapsaCacheSet: vi.fn(),
  mockDecryptedCapsaCacheClear: vi.fn(),
  mockDecryptedCapsaCacheClearAll: vi.fn(),
  mockDecryptedCapsaCacheGetMasterKey: vi.fn(),
  mockDecryptedCapsaCacheGetFileMetadata: vi.fn(),
  mockGenerateKeyBundle: vi.fn(),
}));

// Mock axios
vi.mock('axios', () => ({
  default: {
    create: mockAxiosCreate,
  },
}));

// Mock http-client
vi.mock('../../../src/internal/config/http-client.js', () => ({
  createAxiosConfig: vi.fn().mockReturnValue({
    baseURL: 'https://api.example.com',
    timeout: 60000,
    headers: { 'Content-Type': 'application/json' },
  }),
  configureRetryInterceptor: mockConfigureRetryInterceptor,
  createHttpAgent: vi.fn().mockReturnValue({}),
  createHttpsAgent: vi.fn().mockReturnValue({}),
  DEFAULT_TIMEOUT_CONFIG: {
    apiTimeout: 60000,
    uploadTimeout: 120000,
    downloadTimeout: 30000,
    connectTimeout: 30000,
    keepAliveInterval: 30000,
    maxSockets: 50,
    maxFreeSockets: 10,
  },
}));

// Mock services
vi.mock('../../../src/internal/services/auth-service.js', () => ({
  AuthService: vi.fn().mockImplementation(function () {
    return {
      login: mockAuthServiceLogin,
      logout: mockAuthServiceLogout,
      getToken: mockAuthServiceGetToken,
      setToken: mockAuthServiceSetToken,
      isAuthenticated: mockAuthServiceIsAuthenticated,
      canRefresh: mockAuthServiceCanRefresh,
      refresh: mockAuthServiceRefresh,
      getLastRefreshError: mockAuthServiceGetLastRefreshError,
    };
  }),
}));

vi.mock('../../../src/internal/services/key-service.js', () => ({
  KeyManager: vi.fn().mockImplementation(function () {
    return {
      fetchPartyKeys: mockKeyManagerFetchPartyKeys,
    };
  }),
}));

vi.mock('../../../src/internal/services/limits-service.js', () => ({
  LimitsManager: vi.fn().mockImplementation(function () {
    return {
      getLimits: mockLimitsManagerGetLimits,
      clearCache: mockLimitsManagerClearCache,
    };
  }),
}));

vi.mock('../../../src/internal/services/account-service.js', () => ({
  AccountClient: vi.fn().mockImplementation(function () {
    return {
      getCurrentPublicKey: mockAccountClientGetCurrentPublicKey,
      addPublicKey: mockAccountClientAddPublicKey,
      getKeyHistory: mockAccountClientGetKeyHistory,
      rotateKey: mockAccountClientRotateKey,
    };
  }),
}));

vi.mock('../../../src/internal/services/capsa-service.js', () => ({
  CapsaService: vi.fn().mockImplementation(function () {
    return {
      getCapsa: mockCapsaServiceGetCapsa,
      getDecryptedCapsa: mockCapsaServiceGetDecryptedCapsa,
      listCapsas: mockCapsaServiceListCapsas,
      deleteCapsa: mockCapsaServiceDeleteCapsa,
    };
  }),
}));

vi.mock('../../../src/internal/services/download-service.js', () => ({
  DownloadService: vi.fn().mockImplementation(function () {
    return {
      downloadAndDecryptFile: mockDownloadServiceDownloadAndDecryptFile,
    };
  }),
}));

vi.mock('../../../src/internal/services/upload-service.js', () => ({
  UploadService: vi.fn().mockImplementation(function () {
    return {
      sendCapsas: mockUploadServiceSendCapsas,
    };
  }),
}));

vi.mock('../../../src/internal/services/audit-service.js', () => ({
  AuditService: vi.fn().mockImplementation(function () {
    return {
      getAuditEntries: mockAuditServiceGetAuditEntries,
      createAuditEntry: mockAuditServiceCreateAuditEntry,
    };
  }),
}));

vi.mock('../../../src/internal/capsa-cache.js', () => ({
  DecryptedCapsaCache: vi.fn().mockImplementation(function () {
    return {
      set: mockDecryptedCapsaCacheSet,
      clear: mockDecryptedCapsaCacheClear,
      clearAll: mockDecryptedCapsaCacheClearAll,
      getMasterKey: mockDecryptedCapsaCacheGetMasterKey,
      getFileMetadata: mockDecryptedCapsaCacheGetFileMetadata,
    };
  }),
}));

vi.mock('../../../src/internal/crypto/key-generator.js', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../src/internal/crypto/key-generator.js')>()),
  generateKeyBundle: mockGenerateKeyBundle,
}));

vi.mock('../../../src/builder/capsa-builder.js', () => ({
  CapsaBuilder: vi.fn().mockImplementation(function (creatorId, privateKey, limits) {
    return {
      creatorId,
      privateKey,
      limits,
      addRecipient: vi.fn().mockReturnThis(),
      addFile: vi.fn().mockReturnThis(),
      getRecipientIds: vi.fn().mockReturnValue([]),
    };
  }),
}));

import { CapsaraClient, type CapsaraClientOptions } from '../../../src/client/capsara-client.js';
import { DownloadService } from '../../../src/internal/services/download-service.js';
import { CapsaraAuthError } from '../../../src/errors/auth-error.js';
import { CapsaraError } from '../../../src/errors/capsara-error.js';
import { CapsaraCapsaError } from '../../../src/errors/capsa-error.js';

function createEncryptedFile(overrides: Partial<EncryptedFile> = {}): EncryptedFile {
  return {
    fileId: 'file_001.enc',
    encryptedFilename: 'name',
    filenameIV: 'fiv',
    filenameAuthTag: 'ftag',
    iv: 'iv',
    authTag: 'tag',
    mimetype: 'text/plain',
    size: 100,
    hash: 'hash',
    hashAlgorithm: 'SHA-256',
    ...overrides,
  };
}

function createDecryptedCapsa(overrides: Partial<DecryptedCapsa> = {}): DecryptedCapsa {
  const signatures: DecryptedCapsa['signatures'] = [
    { algorithm: 'ML-DSA-87', signature: 'mldsa' },
    { algorithm: 'ECDSA-P384-SHA384', signature: 'ecdsa' },
  ];
  const keychain = { keys: [] };
  return {
    id: 'capsa_AAAAAAAAAAAAAAAAAAAAAA',
    creator: 'party_123',
    creatorKeyFingerprint: testKeyBundle(0).publicKeyFingerprint,
    version: '3.0.0',
    suite: 'CAPSARA-PQ1',
    createdAt: '2024-01-15T10:30:00Z',
    updatedAt: '2024-01-15T10:30:00Z',
    status: 'active',
    files: [],
    accessControl: {},
    _masterKey: Buffer.from('master-key-bytes'),
    clearMasterKey: vi.fn(),
    keychain,
    signatures,
    stats: { totalSize: 0, fileCount: 0 },
    _encrypted: {
      id: 'capsa_AAAAAAAAAAAAAAAAAAAAAA',
      createdAt: '2024-01-15T10:30:00Z',
      updatedAt: '2024-01-15T10:30:00Z',
      status: 'active',
      creator: 'party_123',
      version: '3.0.0',
      suite: 'CAPSARA-PQ1',
      keyCommitment: '0'.repeat(64),
      signatures,
      keychain,
      files: [],
      accessControl: {},
      totalSize: 0,
    },
    ...overrides,
  };
}

// Helper to create mock axios instance with interceptor support
function createMockAxiosInstance(): AxiosInstance & {
  requestInterceptors: Array<{
    onFulfilled: (config: InternalAxiosRequestConfig) => InternalAxiosRequestConfig;
    onRejected?: (error: unknown) => unknown;
  }>;
  responseInterceptors: Array<{
    onFulfilled: (response: AxiosResponse) => AxiosResponse;
    onRejected?: (error: unknown) => Promise<unknown>;
  }>;
} {
  const requestInterceptors: Array<{
    onFulfilled: (config: InternalAxiosRequestConfig) => InternalAxiosRequestConfig;
    onRejected?: (error: unknown) => unknown;
  }> = [];
  const responseInterceptors: Array<{
    onFulfilled: (response: AxiosResponse) => AxiosResponse;
    onRejected?: (error: unknown) => Promise<unknown>;
  }> = [];

  const instance = {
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
        use: vi.fn((onFulfilled, onRejected) => {
          requestInterceptors.push({ onFulfilled, onRejected });
          return requestInterceptors.length - 1;
        }),
        eject: vi.fn(),
        clear: vi.fn(),
      },
      response: {
        use: vi.fn((onFulfilled, onRejected) => {
          responseInterceptors.push({ onFulfilled, onRejected });
          return responseInterceptors.length - 1;
        }),
        eject: vi.fn(),
        clear: vi.fn(),
      },
    },
    requestInterceptors,
    responseInterceptors,
  } as unknown as AxiosInstance & {
    requestInterceptors: typeof requestInterceptors;
    responseInterceptors: typeof responseInterceptors;
  };

  return instance;
}

describe('CapsaraClient', () => {
  let mockAxios: ReturnType<typeof createMockAxiosInstance>;
  const defaultLimits: SystemLimits = {
    maxFileSize: 50 * 1024 * 1024,
    maxFilesPerCapsa: 100,
    maxTotalSize: 500 * 1024 * 1024,
  };

  beforeEach(() => {
    vi.clearAllMocks();
    mockAxios = createMockAxiosInstance();
    mockAxiosCreate.mockReturnValue(mockAxios);
    mockLimitsManagerGetLimits.mockResolvedValue(defaultLimits);
    mockAuthServiceGetToken.mockReturnValue('test-token');
    mockAuthServiceLogout.mockResolvedValue(true);
  });

  describe('constructor', () => {
    it('should create client with base URL', () => {
      const client = new CapsaraClient('https://api.example.com');
      expect(client).toBeInstanceOf(CapsaraClient);
      expect(mockAxiosCreate).toHaveBeenCalled();
    });

    it('should create client with custom options', () => {
      const options: CapsaraClientOptions = {
        timeout: { apiTimeout: 30000 },
        retry: { maxRetries: 5 },
        maxBatchSize: 200,
        cacheTTL: 10 * 60 * 1000,
      };

      const client = new CapsaraClient('https://api.example.com', options);
      expect(client).toBeInstanceOf(CapsaraClient);
    });

    it('should not log in from constructor options (login is explicit)', async () => {
      const options = {
        credentials: { partyId: 'party_abcdefghijklmnopqrstu', password: 'secret' },
      } as unknown as CapsaraClientOptions;

      new CapsaraClient('https://api.example.com', options);

      // The constructor schedules nothing, so letting pending microtasks run is enough.
      for (let i = 0; i < 5; i++) {
        await Promise.resolve();
      }
      expect(mockAuthServiceLogin).not.toHaveBeenCalled();
    });

    it('should set access token when provided', () => {
      new CapsaraClient('https://api.example.com', {
        accessToken: 'pre-existing-token',
      });

      expect(mockAuthServiceSetToken).toHaveBeenCalledWith('pre-existing-token');
    });

    it('should configure auth request interceptor', () => {
      new CapsaraClient('https://api.example.com');
      expect(mockAxios.interceptors.request.use).toHaveBeenCalled();
    });

    it('should give the download service a 1 GiB decompression limit by default', () => {
      new CapsaraClient('https://api.example.com');

      expect(vi.mocked(DownloadService)).toHaveBeenLastCalledWith(expect.objectContaining({ maxDecompressedSize: 1_073_741_824 }));
    });

    it('should pass the maxDecompressedSize option to the download service', () => {
      new CapsaraClient('https://api.example.com', { maxDecompressedSize: 4096 });

      expect(vi.mocked(DownloadService)).toHaveBeenLastCalledWith(expect.objectContaining({ maxDecompressedSize: 4096 }));
    });
  });

  describe('authentication', () => {
    it('should login with credentials', async () => {
      const authResponse: AuthResponse = {
        party: { id: 'party_123', email: 'test@example.com', name: 'Test', kind: 'organization' },
        accessToken: 'token',
        refreshToken: 'refresh',
        expiresIn: 3600,
      };
      mockAuthServiceLogin.mockResolvedValue(authResponse);

      const client = new CapsaraClient('https://api.example.com');
      const result = await client.login({ partyId: 'party_abcdefghijklmnopqrstu', password: 'secret' });

      expect(result).toEqual(authResponse);
      expect(mockAuthServiceLogin).toHaveBeenCalledWith({ partyId: 'party_abcdefghijklmnopqrstu', password: 'secret' });
    });

    it('should logout and clear cache', async () => {
      const client = new CapsaraClient('https://api.example.com');
      const result = await client.logout();

      expect(result).toBe(true);
      expect(mockDecryptedCapsaCacheClearAll).toHaveBeenCalled();
      expect(mockAuthServiceLogout).toHaveBeenCalled();
    });

    it('should clear the cache and surface a failed server logout', async () => {
      const failure = new CapsaraAuthError('Failed to logout', 'LOGOUT_FAILED', 500);
      mockAuthServiceLogout.mockRejectedValueOnce(failure);
      const client = new CapsaraClient('https://api.example.com');

      await expect(client.logout()).rejects.toBe(failure);
      expect(mockDecryptedCapsaCacheClearAll).toHaveBeenCalled();
    });

    it('should not throw from destroy when the server logout fails', async () => {
      mockAuthServiceLogout.mockRejectedValueOnce(new CapsaraAuthError('Failed to logout', 'LOGOUT_FAILED', 500));
      const client = new CapsaraClient('https://api.example.com');

      await expect(client.destroy()).resolves.toBeUndefined();
    });

    it('should check authentication status', () => {
      mockAuthServiceIsAuthenticated.mockReturnValue(true);

      const client = new CapsaraClient('https://api.example.com');
      expect(client.isAuthenticated()).toBe(true);
    });

    it('should set private key', () => {
      const client = new CapsaraClient('https://api.example.com');
      client.setPrivateKey(testKeyBundle(0).privateKeyBundle);
      // Identity is private, but we can test it by creating a builder
    });
  });

  describe('capsa operations', () => {
    it('should create capsa builder with limits', async () => {
      mockAuthServiceLogin.mockResolvedValue({
        party: { id: 'party_123', email: 'test@example.com', name: 'Test', kind: 'organization' },
        accessToken: 'token', refreshToken: 'refresh', expiresIn: 3600,
      });

      const client = new CapsaraClient('https://api.example.com');
      await client.login({ partyId: 'party_abcdefghijklmnopqrstu', password: 'secret' });
      client.setPrivateKey(testKeyBundle(0).privateKeyBundle);

      const builder = await client.createCapsaBuilder();

      expect(mockLimitsManagerGetLimits).toHaveBeenCalled();
      expect(builder).toBeDefined();
    });

    it('should throw if creating builder without identity', async () => {
      const client = new CapsaraClient('https://api.example.com');

      await expect(client.createCapsaBuilder()).rejects.toMatchObject({
        name: 'CapsaraError',
        code: 'NOT_LOGGED_IN',
        statusCode: 0,
        message: 'Creator identity not set. Call login() first.',
      });
    });

    it('should send capsas', async () => {
      const sendResult = {
        batchId: 'batch_123',
        successful: 1,
        failed: 0,
        created: [{ packageId: 'capsa_AAAAAAAAAAAAAAAAAAAAAA', index: 0 }],
      };
      mockUploadServiceSendCapsas.mockResolvedValue(sendResult);
      mockAuthServiceLogin.mockResolvedValue({
        party: { id: 'party_123', email: 'test@example.com', name: 'Test', kind: 'organization' },
        accessToken: 'token', refreshToken: 'refresh', expiresIn: 3600,
      });

      const client = new CapsaraClient('https://api.example.com');
      await client.login({ partyId: 'party_abcdefghijklmnopqrstu', password: 'secret' });
      client.setPrivateKey(testKeyBundle(0).privateKeyBundle);

      const result = await client.sendCapsas([]);

      expect(result).toEqual(sendResult);
    });

    it('should throw if sending without identity', async () => {
      const client = new CapsaraClient('https://api.example.com');

      await expect(client.sendCapsas([])).rejects.toMatchObject({ code: 'NOT_LOGGED_IN', statusCode: 0 });
    });

    it('should get encrypted capsa when decrypt=false', async () => {
      const capsa = { id: 'capsa_AAAAAAAAAAAAAAAAAAAAAA', creator: 'party_123', status: 'active' };
      mockCapsaServiceGetCapsa.mockResolvedValue(capsa);

      const client = new CapsaraClient('https://api.example.com');
      const result = await client.getCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA', { decrypt: false });

      expect(result).toEqual(capsa);
      expect(mockCapsaServiceGetCapsa).toHaveBeenCalledWith('capsa_AAAAAAAAAAAAAAAAAAAAAA');
    });

    it('should get and decrypt capsa by default', async () => {
      const decrypted = createDecryptedCapsa();
      mockCapsaServiceGetDecryptedCapsa.mockResolvedValue(decrypted);

      const client = new CapsaraClient('https://api.example.com');
      client.setPrivateKey(testKeyBundle(0).privateKeyBundle);

      const result = await client.getCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA');

      expect(result).toEqual(decrypted);
      expect(mockDecryptedCapsaCacheSet).toHaveBeenCalled();
    });

    it('should cache the signed size, hash and original size of each verified file', async () => {
      const file = createEncryptedFile({ hash: 'a'.repeat(64), compressed: true, originalSize: 4096 });
      const decrypted = createDecryptedCapsa({ files: [file] });
      mockCapsaServiceGetDecryptedCapsa.mockResolvedValue(decrypted);

      const client = new CapsaraClient('https://api.example.com');
      client.setPrivateKey(testKeyBundle(0).privateKeyBundle);
      await client.getCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA');

      expect(mockDecryptedCapsaCacheSet).toHaveBeenCalledWith('capsa_AAAAAAAAAAAAAAAAAAAAAA', decrypted._masterKey, [
        {
          fileId: file.fileId,
          size: 100,
          hash: 'a'.repeat(64),
          iv: file.iv,
          authTag: file.authTag,
          compressed: true,
          originalSize: 4096,
          encryptedFilename: file.encryptedFilename,
          filenameIV: file.filenameIV,
          filenameAuthTag: file.filenameAuthTag,
        },
      ]);
    });

    it('should throw if decrypting without identity', async () => {
      const client = new CapsaraClient('https://api.example.com');

      await expect(client.getCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA')).rejects.toMatchObject({
        name: 'CapsaraError',
        code: 'MISSING_PRIVATE_KEY',
        statusCode: 0,
        message: 'Private key required. Call setPrivateKey() first.',
      });
    });

    it('should throw MISSING_PRIVATE_KEY when creating a builder after login without a private key', async () => {
      const client = new CapsaraClient('https://api.example.com');
      (client as unknown as { creatorId: string }).creatorId = 'party_self';

      await expect(client.createCapsaBuilder()).rejects.toMatchObject({ code: 'MISSING_PRIVATE_KEY', statusCode: 0 });
    });

    it('should deduplicate concurrent getCapsa requests', async () => {
      const decrypted = createDecryptedCapsa();
      mockCapsaServiceGetDecryptedCapsa.mockResolvedValue(decrypted);

      const client = new CapsaraClient('https://api.example.com');
      client.setPrivateKey(testKeyBundle(0).privateKeyBundle);

      // Fire two concurrent requests
      const [result1, result2] = await Promise.all([
        client.getCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA'),
        client.getCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA'),
      ]);

      expect(result1).toEqual(result2);
      // Should only call service once
      expect(mockCapsaServiceGetDecryptedCapsa).toHaveBeenCalledTimes(1);
    });

    it('should list capsas', async () => {
      const response = { capsas: [], pagination: { limit: 20, hasMore: false } };
      mockCapsaServiceListCapsas.mockResolvedValue(response);

      const client = new CapsaraClient('https://api.example.com');
      const result = await client.listCapsas({ status: 'active' });

      expect(result).toEqual(response);
    });

    it('should delete capsa and clear cache', async () => {
      mockCapsaServiceDeleteCapsa.mockResolvedValue(undefined);

      const client = new CapsaraClient('https://api.example.com');
      await client.deleteCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA');

      expect(mockDecryptedCapsaCacheClear).toHaveBeenCalledWith('capsa_AAAAAAAAAAAAAAAAAAAAAA');
      expect(mockCapsaServiceDeleteCapsa).toHaveBeenCalledWith('capsa_AAAAAAAAAAAAAAAAAAAAAA');
    });
  });

  describe('file operations', () => {
    it('should download file using cached data', async () => {
      mockDecryptedCapsaCacheGetMasterKey.mockReturnValue('master-key');
      mockDecryptedCapsaCacheGetFileMetadata.mockReturnValue({
        size: 100,
        hash: 'hash',
        iv: 'iv',
        authTag: 'tag',
        encryptedFilename: 'name',
        filenameIV: 'fiv',
        filenameAuthTag: 'ftag',
      });
      mockDownloadServiceDownloadAndDecryptFile.mockResolvedValue({
        data: Buffer.from('file content'),
        filename: 'test.txt',
      });

      const client = new CapsaraClient('https://api.example.com');
      const result = await client.downloadFile('capsa_AAAAAAAAAAAAAAAAAAAAAA', 'file_001.enc');

      expect(result.filename).toBe('test.txt');
      expect(mockCapsaServiceGetDecryptedCapsa).not.toHaveBeenCalled();
    });

    it('should auto-fetch capsa if not cached', async () => {
      // First call returns null (not cached)
      mockDecryptedCapsaCacheGetMasterKey.mockReturnValueOnce(null);
      mockDecryptedCapsaCacheGetFileMetadata.mockReturnValueOnce(null);

      // After fetch, return cached values
      mockDecryptedCapsaCacheGetMasterKey.mockReturnValue('master-key');
      mockDecryptedCapsaCacheGetFileMetadata.mockReturnValue({
        size: 100,
        hash: 'hash',
        iv: 'iv',
        authTag: 'tag',
        encryptedFilename: 'name',
        filenameIV: 'fiv',
        filenameAuthTag: 'ftag',
      });

      const decrypted = createDecryptedCapsa({ files: [createEncryptedFile()] });
      mockCapsaServiceGetDecryptedCapsa.mockResolvedValue(decrypted);
      mockDownloadServiceDownloadAndDecryptFile.mockResolvedValue({
        data: Buffer.from('content'),
        filename: 'test.txt',
      });

      const client = new CapsaraClient('https://api.example.com');
      client.setPrivateKey(testKeyBundle(0).privateKeyBundle);

      const result = await client.downloadFile('capsa_AAAAAAAAAAAAAAAAAAAAAA', 'file_001.enc');

      expect(mockCapsaServiceGetDecryptedCapsa).toHaveBeenCalled();
      expect(result.filename).toBe('test.txt');
    });

    const fileMetadata = { size: 100, hash: 'hash', iv: 'iv', authTag: 'tag', encryptedFilename: 'name', filenameIV: 'fiv', filenameAuthTag: 'ftag' };

    it('should decrypt with its own copy of the cached master key and zero it afterwards', async () => {
      const cachedKey = Buffer.alloc(32, 7);
      mockDecryptedCapsaCacheGetMasterKey.mockReturnValue(cachedKey);
      mockDecryptedCapsaCacheGetFileMetadata.mockReturnValue(fileMetadata);
      let usedKey: Buffer | undefined;
      let keyDuringDownload: Buffer | undefined;
      mockDownloadServiceDownloadAndDecryptFile.mockImplementation(async (_c: string, _f: string, key: Buffer) => {
        usedKey = key;
        keyDuringDownload = Buffer.from(key);
        cachedKey.fill(0);
        return { data: Buffer.from('content'), filename: 'a.txt' };
      });

      await new CapsaraClient('https://api.example.com').downloadFile('capsa_AAAAAAAAAAAAAAAAAAAAAA', 'file_001.enc');

      expect(usedKey).not.toBe(cachedKey);
      expect(keyDuringDownload).toEqual(Buffer.alloc(32, 7));
      expect(usedKey).toEqual(Buffer.alloc(32, 0));
    });

    it('should zero its master key copy when the download fails', async () => {
      const cachedKey = Buffer.alloc(32, 9);
      mockDecryptedCapsaCacheGetMasterKey.mockReturnValue(cachedKey);
      mockDecryptedCapsaCacheGetFileMetadata.mockReturnValue(fileMetadata);
      let usedKey: Buffer | undefined;
      mockDownloadServiceDownloadAndDecryptFile.mockImplementation(async (_c: string, _f: string, key: Buffer) => {
        usedKey = key;
        throw new Error('blob unavailable');
      });

      await expect(new CapsaraClient('https://api.example.com').downloadFile('capsa_AAAAAAAAAAAAAAAAAAAAAA', 'file_001.enc')).rejects.toThrow('blob unavailable');

      expect(usedKey).toEqual(Buffer.alloc(32, 0));
      expect(cachedKey).toEqual(Buffer.alloc(32, 9));
    });

    it('should throw if file not found in capsa', async () => {
      mockDecryptedCapsaCacheGetMasterKey.mockReturnValue(null);
      mockDecryptedCapsaCacheGetFileMetadata.mockReturnValue(null);

      const decrypted = createDecryptedCapsa();
      mockCapsaServiceGetDecryptedCapsa.mockResolvedValue(decrypted);

      const client = new CapsaraClient('https://api.example.com');
      client.setPrivateKey(testKeyBundle(0).privateKeyBundle);

      const error = await client.downloadFile('capsa_AAAAAAAAAAAAAAAAAAAAAA', 'file_missing.enc').catch((e: unknown) => e);

      expect(error).toBeInstanceOf(CapsaraCapsaError);
      expect(error).toMatchObject({
        code: 'FILE_NOT_FOUND',
        statusCode: 0,
        details: { capsaId: 'capsa_AAAAAAAAAAAAAAAAAAAAAA', fileId: 'file_missing.enc' },
        message: 'File file_missing.enc not found in capsa capsa_AAAAAAAAAAAAAAAAAAAAAA',
      });
    });
  });

  describe('audit operations', () => {
    it('should get audit entries', async () => {
      const response = {
        auditEntries: [],
        pagination: { page: 1, limit: 100, total: 0, totalPages: 0 },
      };
      mockAuditServiceGetAuditEntries.mockResolvedValue(response);

      const client = new CapsaraClient('https://api.example.com');
      const result = await client.getAuditEntries('capsa_AAAAAAAAAAAAAAAAAAAAAA');

      expect(result).toEqual(response);
    });

    it('should create audit entry', async () => {
      const response = { success: true, message: 'Created' };
      mockAuditServiceCreateAuditEntry.mockResolvedValue(response);

      const client = new CapsaraClient('https://api.example.com');
      const result = await client.createAuditEntry('capsa_AAAAAAAAAAAAAAAAAAAAAA', { action: 'log' });

      expect(result).toEqual(response);
    });
  });

  describe('account operations', () => {
    it('should get current public key', async () => {
      const keyInfo = {
        publicKeyBundle: testKeyBundle(0).publicKeyBundle,
        keyFingerprint: testKeyBundle(0).publicKeyFingerprint,
        createdAt: '2024-01-15T10:30:00Z',
        isActive: true,
      };
      mockAccountClientGetCurrentPublicKey.mockResolvedValue(keyInfo);

      const client = new CapsaraClient('https://api.example.com');
      const result = await client.getCurrentPublicKey();

      expect(result).toEqual(keyInfo);
    });

    it('should add public key', async () => {
      const keyBundle = testKeyBundle(0);
      const keyInfo = {
        publicKeyBundle: keyBundle.publicKeyBundle,
        keyFingerprint: keyBundle.publicKeyFingerprint,
        createdAt: '2024-01-15T10:30:00Z',
        isActive: true,
      };
      mockAccountClientAddPublicKey.mockResolvedValue(keyInfo);

      const client = new CapsaraClient('https://api.example.com');
      const result = await client.addPublicKey(keyBundle.publicKeyBundle, keyBundle.publicKeyFingerprint, 'reason');

      expect(result).toEqual(keyInfo);
      expect(mockAccountClientAddPublicKey).toHaveBeenCalledWith(keyBundle.publicKeyBundle, keyBundle.publicKeyFingerprint, 'reason');
    });

    it('should get key history', async () => {
      const history = [{ keyFingerprint: 'fp', rotatedAt: '2024-01-01T00:00:00Z', rotatedBy: 'party_a', envelopesAffected: 2 }];
      mockAccountClientGetKeyHistory.mockResolvedValue(history);

      const client = new CapsaraClient('https://api.example.com');
      const result = await client.getKeyHistory();

      expect(result).toEqual(history);
    });

    it('should rotate key', async () => {
      const keyBundle = testKeyBundle(0);
      const rotateResult = {
        keyBundle,
        serverInfo: {
          publicKeyBundle: keyBundle.publicKeyBundle,
          keyFingerprint: keyBundle.publicKeyFingerprint,
          createdAt: '2024-01-01',
          isActive: true,
        },
      };
      mockAccountClientRotateKey.mockResolvedValue(rotateResult);

      const client = new CapsaraClient('https://api.example.com');
      const result = await client.rotateKey();

      expect(result).toEqual(rotateResult);
    });
  });

  describe('utilities', () => {
    it('should get limits', async () => {
      const client = new CapsaraClient('https://api.example.com');
      const limits = await client.getLimits();

      expect(limits).toEqual(defaultLimits);
    });

    it('should generate a key bundle (static)', async () => {
      const keyBundle = testKeyBundle(0);
      mockGenerateKeyBundle.mockResolvedValue(keyBundle);

      const result = await CapsaraClient.generateKeyBundle();

      expect(result).toBe(keyBundle);
      expect(result.suite).toBe('CAPSARA-PQ1');
    });

    it('should clear cache', () => {
      const client = new CapsaraClient('https://api.example.com');
      client.clearCache();

      expect(mockDecryptedCapsaCacheClearAll).toHaveBeenCalled();
    });

    it('should destroy client and cleanup', async () => {
      const client = new CapsaraClient('https://api.example.com');
      client.setPrivateKey(testKeyBundle(0).privateKeyBundle);

      await client.destroy();

      expect(mockDecryptedCapsaCacheClearAll).toHaveBeenCalled();
      expect(mockAuthServiceLogout).toHaveBeenCalled();
    });
  });

  describe('previous private keys', () => {
    const currentKey = testKeyBundle(0).privateKeyBundle;
    const oldKey = testKeyBundle(1).privateKeyBundle;
    const olderKey = testKeyBundle(2).privateKeyBundle;

    /** The loaded private key bundle the client hands to decryption for testKeyBundle(index). */
    function loaded(index: number): unknown {
      const members = JSON.parse(testKeyBundle(index).privateKeyBundle) as Record<string, string>;
      // The loaded bundle holds the decoded seeds and scalars of the text, not the text
      return expect.objectContaining({
        fingerprint: testKeyBundle(index).publicKeyFingerprint,
        keys: expect.objectContaining({
          mlKemSeed: Buffer.from(members['mlKem1024Seed']!, 'base64url'),
          ecdhScalar: Buffer.from(members['ecdhP384PrivateKey']!, 'base64url'),
          mlDsaSeed: Buffer.from(members['mlDsa87Seed']!, 'base64url'),
          ecdsaScalar: Buffer.from(members['ecdsaP384PrivateKey']!, 'base64url'),
        }) as unknown,
      });
    }

    /** The private key bundle objects the client handed to the capsa service on its first call. */
    function handedToDecryption(): { current: LoadedPrivateKeyBundle; previous: LoadedPrivateKeyBundle[] } {
      const call = mockCapsaServiceGetDecryptedCapsa.mock.calls[0] as
        | [string, LoadedPrivateKeyBundle, { previousPrivateKeys: LoadedPrivateKeyBundle[] }]
        | undefined;
      expect(call).toBeDefined();
      return { current: call![1], previous: call![2].previousPrivateKeys };
    }

    function secretBytes(bundle: LoadedPrivateKeyBundle): Buffer {
      return Buffer.concat([bundle.keys.mlKemSeed, bundle.keys.ecdhScalar, bundle.keys.mlDsaSeed, bundle.keys.ecdsaScalar]);
    }

    const ZEROED = Buffer.alloc(64 + 48 + 32 + 48);
    const current = loaded(0);
    const old = loaded(1);
    const older = loaded(2);

    function decryptedStub() {
      return { id: 'capsa_AAAAAAAAAAAAAAAAAAAAAA', files: [], _masterKey: Buffer.alloc(32) };
    }

    it('passes the caller party ID and previous keys from options to decryption', async () => {
      mockAuthServiceLogin.mockResolvedValue({
        party: { id: 'party_me', email: 'e', name: 'n', kind: 'organization' },
        accessToken: 't',
        refreshToken: 'r',
        expiresIn: 3600,
      });
      mockCapsaServiceGetDecryptedCapsa.mockResolvedValue(decryptedStub());

      const client = new CapsaraClient('https://api.example.com', { previousPrivateKeys: [oldKey] });
      await client.login({ partyId: 'party_me', password: 'p' });
      client.setPrivateKey(currentKey);
      client.addPreviousPrivateKey(olderKey);

      await client.getCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA');

      expect(mockCapsaServiceGetDecryptedCapsa).toHaveBeenCalledWith('capsa_AAAAAAAAAAAAAAAAAAAAAA', current, {
        partyId: 'party_me',
        previousPrivateKeys: [old, older],
      });
    });

    it('omits the party ID when the client only has an access token', async () => {
      mockCapsaServiceGetDecryptedCapsa.mockResolvedValue(decryptedStub());

      const client = new CapsaraClient('https://api.example.com', { accessToken: 'token' });
      client.setPrivateKey(currentKey);

      await client.getCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA');

      expect(mockCapsaServiceGetDecryptedCapsa).toHaveBeenCalledWith('capsa_AAAAAAAAAAAAAAAAAAAAAA', current, { previousPrivateKeys: [] });
    });

    it('ignores a duplicate previous key', async () => {
      mockCapsaServiceGetDecryptedCapsa.mockResolvedValue(decryptedStub());

      const client = new CapsaraClient('https://api.example.com');
      client.setPrivateKey(currentKey);
      client.addPreviousPrivateKey(oldKey);
      client.addPreviousPrivateKey(oldKey);

      await client.getCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA');

      expect(mockCapsaServiceGetDecryptedCapsa.mock.calls[0]?.[2]).toEqual({ previousPrivateKeys: [old] });
    });

    const invalidKey = expect.objectContaining({ code: 'INVALID_PRIVATE_KEY', statusCode: 0 });

    it('rejects an invalid previous key and keeps the existing ones', async () => {
      mockCapsaServiceGetDecryptedCapsa.mockResolvedValue(decryptedStub());
      const client = new CapsaraClient('https://api.example.com');
      client.setPrivateKey(currentKey);
      client.addPreviousPrivateKey(oldKey);

      expect(() => client.addPreviousPrivateKey('not a key')).toThrow(invalidKey);
      expect(() => client.addPreviousPrivateKey('not a key')).toThrow(SUITE_MESSAGES.INVALID_PRIVATE_KEY);
      await client.getCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA');

      expect(mockCapsaServiceGetDecryptedCapsa.mock.calls[0]?.[2]).toEqual({ previousPrivateKeys: [old] });
    });

    it('rejects an invalid previous key passed in options', () => {
      expect(() => new CapsaraClient('https://api.example.com', { previousPrivateKeys: ['nope'] })).toThrow(invalidKey);
    });

    it('rejects an invalid current key and keeps the one already set', async () => {
      mockCapsaServiceGetDecryptedCapsa.mockResolvedValue(decryptedStub());
      const client = new CapsaraClient('https://api.example.com');
      client.setPrivateKey(currentKey);

      expect(() => client.setPrivateKey('-----BEGIN PRIVATE KEY-----\nKey\n-----END PRIVATE KEY-----')).toThrow(invalidKey);
      expect(() => client.setPrivateKey('')).toThrow(SUITE_MESSAGES.INVALID_PRIVATE_KEY);
      await client.getCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA');

      expect(mockCapsaServiceGetDecryptedCapsa).toHaveBeenCalledWith('capsa_AAAAAAAAAAAAAAAAAAAAAA', current, { previousPrivateKeys: [] });
    });

    it.each([
      ['text in another key format', '-----BEGIN PRIVATE KEY-----\nKey\n-----END PRIVATE KEY-----'],
      ['text that is not JSON', 'garbage'],
      ['a JSON object that is not a private key bundle', '{"type":"capsara-private-key-bundle","suite":"CAPSARA-PQ1"}'],
      ['a public key bundle', JSON.stringify(testKeyBundle(0).publicKeyBundle)],
    ])('rejects %s as a private key bundle', (_name, text) => {
      const client = new CapsaraClient('https://api.example.com');

      expect(() => client.setPrivateKey(text)).toThrow(invalidKey);
      expect(() => client.setPrivateKey(text)).toThrow(SUITE_MESSAGES.INVALID_PRIVATE_KEY);
      expect(() => client.addPreviousPrivateKey(text)).toThrow(invalidKey);
      expect(() => new CapsaraClient('https://api.example.com', { previousPrivateKeys: [text] })).toThrow(invalidKey);
    });

    it('throws a CapsaraError for an invalid private key bundle', () => {
      const client = new CapsaraClient('https://api.example.com');
      let error: unknown;
      try {
        client.setPrivateKey('garbage');
      } catch (e) {
        error = e;
      }

      expect(error).toBeInstanceOf(CapsaraError);
      expect(error).toMatchObject({ code: 'INVALID_PRIVATE_KEY', statusCode: 0, message: SUITE_MESSAGES.INVALID_PRIVATE_KEY });
    });

    function rotation(index: number) {
      const keyBundle = testKeyBundle(index);
      return {
        keyBundle,
        serverInfo: {
          publicKeyBundle: keyBundle.publicKeyBundle,
          keyFingerprint: keyBundle.publicKeyFingerprint,
          createdAt: '2024-01-01',
          isActive: true,
        },
      };
    }

    it('switches to the rotated key and keeps the old one as a previous key', async () => {
      mockAccountClientRotateKey.mockResolvedValue(rotation(0));
      mockCapsaServiceGetDecryptedCapsa.mockResolvedValue(decryptedStub());

      const client = new CapsaraClient('https://api.example.com');
      client.setPrivateKey(oldKey);
      await client.rotateKey();
      await client.getCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA');

      expect(mockCapsaServiceGetDecryptedCapsa).toHaveBeenCalledWith('capsa_AAAAAAAAAAAAAAAAAAAAAA', current, { previousPrivateKeys: [old] });
      expect(mockDecryptedCapsaCacheClearAll).toHaveBeenCalled();
    });

    it('returns the new key bundle and the server record from rotateKey', async () => {
      const rotated = rotation(0);
      mockAccountClientRotateKey.mockResolvedValue(rotated);

      const client = new CapsaraClient('https://api.example.com');
      client.setPrivateKey(oldKey);
      const result = await client.rotateKey();

      expect(result).toBe(rotated);
      expect(result.keyBundle.privateKeyBundle).toBe(currentKey);
      expect(result.serverInfo.keyFingerprint).toBe(testKeyBundle(0).publicKeyFingerprint);
    });

    it('keeps every earlier private key bundle across two rotations', async () => {
      mockCapsaServiceGetDecryptedCapsa.mockResolvedValue(decryptedStub());

      const client = new CapsaraClient('https://api.example.com');
      client.setPrivateKey(olderKey);
      mockAccountClientRotateKey.mockResolvedValueOnce(rotation(1));
      await client.rotateKey();
      mockAccountClientRotateKey.mockResolvedValueOnce(rotation(0));
      await client.rotateKey();
      await client.getCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA');

      expect(mockCapsaServiceGetDecryptedCapsa).toHaveBeenCalledWith('capsa_AAAAAAAAAAAAAAAAAAAAAA', current, { previousPrivateKeys: [older, old] });
    });

    it('does not keep a previous key when the rotated bundle is the one already set', async () => {
      mockAccountClientRotateKey.mockResolvedValue(rotation(0));
      mockCapsaServiceGetDecryptedCapsa.mockResolvedValue(decryptedStub());

      const client = new CapsaraClient('https://api.example.com');
      client.setPrivateKey(currentKey);
      await client.rotateKey();
      await client.getCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA');

      expect(mockCapsaServiceGetDecryptedCapsa).toHaveBeenCalledWith('capsa_AAAAAAAAAAAAAAAAAAAAAA', current, { previousPrivateKeys: [] });
    });

    it('passes rotation options through to the account client', async () => {
      mockAccountClientRotateKey.mockResolvedValue(rotation(0));
      const onKeyBundleGenerated = vi.fn();

      await new CapsaraClient('https://api.example.com').rotateKey({ onKeyBundleGenerated, reason: 'scheduled' });

      expect(mockAccountClientRotateKey).toHaveBeenCalledWith({ onKeyBundleGenerated, reason: 'scheduled' });
    });

    it('sets the rotated key without a previous key when none was set', async () => {
      mockAccountClientRotateKey.mockResolvedValue(rotation(0));
      mockCapsaServiceGetDecryptedCapsa.mockResolvedValue(decryptedStub());

      const client = new CapsaraClient('https://api.example.com');
      await client.rotateKey();
      await client.getCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA');

      expect(mockCapsaServiceGetDecryptedCapsa).toHaveBeenCalledWith('capsa_AAAAAAAAAAAAAAAAAAAAAA', current, { previousPrivateKeys: [] });
    });

    it('keeps the current key when registering the new key fails', async () => {
      mockAccountClientRotateKey.mockRejectedValue(new Error('Key registration failed'));
      mockCapsaServiceGetDecryptedCapsa.mockResolvedValue(decryptedStub());

      const client = new CapsaraClient('https://api.example.com');
      client.setPrivateKey(oldKey);
      await expect(client.rotateKey()).rejects.toThrow('Key registration failed');
      await client.getCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA');

      expect(mockCapsaServiceGetDecryptedCapsa).toHaveBeenCalledWith('capsa_AAAAAAAAAAAAAAAAAAAAAA', old, { previousPrivateKeys: [] });
    });

    it('holds no copy of the private key bundle text', async () => {
      mockCapsaServiceGetDecryptedCapsa.mockResolvedValue(decryptedStub());
      const client = new CapsaraClient('https://api.example.com', { previousPrivateKeys: [oldKey] });
      client.setPrivateKey(currentKey);

      await client.getCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA');

      const handed = handedToDecryption();
      for (const bundle of [handed.current, ...handed.previous]) {
        expect(Object.keys(bundle).sort()).toEqual(['fingerprint', 'keys', 'publicKeys']);
        expect(bundle).not.toHaveProperty('text');
      }
      const internals = client as unknown as { creatorPrivateKey: unknown; previousPrivateKeys: unknown[] };
      expect(internals.creatorPrivateKey).toBe(handed.current);
      expect(internals.previousPrivateKeys).toEqual(handed.previous);
      for (const value of Object.values(client as unknown as Record<string, unknown>)) {
        expect(value).not.toBe(currentKey);
        expect(value).not.toBe(oldKey);
      }
    });

    it('overwrites the current and previous private keys with zeros on destroy', async () => {
      mockCapsaServiceGetDecryptedCapsa.mockResolvedValue(decryptedStub());
      const client = new CapsaraClient('https://api.example.com', { previousPrivateKeys: [oldKey] });
      client.setPrivateKey(currentKey);
      client.addPreviousPrivateKey(olderKey);
      await client.getCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA');
      const handed = handedToDecryption();
      expect(handed.previous).toHaveLength(2);
      for (const bundle of [handed.current, ...handed.previous]) {
        expect(secretBytes(bundle).equals(ZEROED)).toBe(false);
      }

      await client.destroy();

      for (const bundle of [handed.current, ...handed.previous]) {
        expect(secretBytes(bundle).equals(ZEROED)).toBe(true);
      }
    });

    it('overwrites a replaced current key with zeros when setPrivateKey sets another', async () => {
      mockCapsaServiceGetDecryptedCapsa.mockResolvedValue(decryptedStub());
      const client = new CapsaraClient('https://api.example.com');
      client.setPrivateKey(oldKey);
      await client.getCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA');
      const replaced = handedToDecryption().current;
      expect(replaced.fingerprint).toBe(testKeyBundle(1).publicKeyFingerprint);
      expect(secretBytes(replaced).equals(ZEROED)).toBe(false);

      client.setPrivateKey(currentKey);

      expect(secretBytes(replaced).equals(ZEROED)).toBe(true);
      // The key now in use is whole
      mockCapsaServiceGetDecryptedCapsa.mockClear();
      await client.getCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA');
      expect(mockCapsaServiceGetDecryptedCapsa).toHaveBeenCalledWith('capsa_AAAAAAAAAAAAAAAAAAAAAA', current, { previousPrivateKeys: [] });
    });

    it('does not overwrite the old key that a rotation keeps as a previous key', async () => {
      mockAccountClientRotateKey.mockResolvedValue(rotation(0));
      mockCapsaServiceGetDecryptedCapsa.mockResolvedValue(decryptedStub());
      const client = new CapsaraClient('https://api.example.com');
      client.setPrivateKey(oldKey);
      await client.getCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA');
      const before = handedToDecryption().current;

      await client.rotateKey();
      // Setting the rotated key again replaces a copy of it, never the kept previous key
      client.setPrivateKey(currentKey);
      mockCapsaServiceGetDecryptedCapsa.mockClear();
      await client.getCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA');

      const handed = handedToDecryption();
      expect(handed.previous).toEqual([before]);
      expect(handed.previous[0]).toBe(before);
      expect(secretBytes(before).equals(ZEROED)).toBe(false);
      expect(mockCapsaServiceGetDecryptedCapsa).toHaveBeenCalledWith('capsa_AAAAAAAAAAAAAAAAAAAAAA', current, { previousPrivateKeys: [old] });
    });

    it('forgets previous keys on destroy', async () => {
      mockCapsaServiceGetDecryptedCapsa.mockResolvedValue(decryptedStub());

      const client = new CapsaraClient('https://api.example.com', { previousPrivateKeys: [oldKey] });
      await client.destroy();
      client.setPrivateKey(currentKey);
      await client.getCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA');

      expect(mockCapsaServiceGetDecryptedCapsa.mock.calls[0]?.[2]).toEqual({ previousPrivateKeys: [] });
    });
  });

  describe('auth interceptor behavior', () => {
    it('should add auth header to requests', () => {
      mockAuthServiceGetToken.mockReturnValue('my-token');
      new CapsaraClient('https://api.example.com');

      // Get the request interceptor
      const interceptor = mockAxios.requestInterceptors[0];
      const config = { headers: {} } as InternalAxiosRequestConfig;
      const result = interceptor!.onFulfilled(config);

      expect(result.headers.Authorization).toBe('Bearer my-token');
    });

    it('should not add auth header when no token', () => {
      mockAuthServiceGetToken.mockReturnValue(null);
      new CapsaraClient('https://api.example.com');

      const interceptor = mockAxios.requestInterceptors[0];
      const config = { headers: {} } as InternalAxiosRequestConfig;
      const result = interceptor!.onFulfilled(config);

      expect(result.headers.Authorization).toBeUndefined();
    });
  });
});
