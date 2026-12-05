/**
 * Tests for download-service.ts - File download and decryption service
 * @file tests/unit/internal/services/download-service.test.ts
 */

import { describe, it, expect, vi, beforeEach, afterEach, type Mock } from 'vitest';
import type { AxiosInstance } from 'axios';

import { CapsaraCapsaError } from '../../../../src/errors/capsa-error.js';
import { CapsaraAuthError } from '../../../../src/errors/auth-error.js';
import {
  DownloadService,
  type DownloadServiceOptions,
  type FileMetadata,
} from '../../../../src/internal/services/download-service.js';
import { compressData } from '../../../../src/internal/crypto/compression.js';
import { computeHash, encryptAES, encryptAESRaw, generateMasterKey } from '../../../../src/internal/crypto/primitives.js';
import * as primitives from '../../../../src/internal/crypto/primitives.js';
import { SUITE_MESSAGES } from '../../../../src/internal/crypto/suite.js';
import { INVALID_CAPSA_ID_MESSAGE, INVALID_FILE_ID_MESSAGE } from '../../../../src/internal/utils/capsa-id.js';
import { decryptCapsa, DEFAULT_MAX_DECOMPRESSED_SIZE } from '../../../../src/internal/decryptor/capsa-decryptor.js';
import { buildTestCapsa } from '../../../fixtures/capsas.js';
import { testKeyBundle } from '../../../fixtures/key-bundles.js';

const CAPSA_ID = 'capsa_AAAAAAAAAAAAAAAAAAAAAA';

// Helper to create mock axios instance
function createMockAxiosInstance(): AxiosInstance {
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
      request: { use: vi.fn(), eject: vi.fn(), clear: vi.fn() },
      response: { use: vi.fn(), eject: vi.fn(), clear: vi.fn() },
    },
  } as unknown as AxiosInstance;
}

// Helper to create default options
function createDefaultOptions(
  overrides?: Partial<DownloadServiceOptions>
): DownloadServiceOptions {
  return {
    axiosInstance: createMockAxiosInstance(),
    blobClient: createMockAxiosInstance(),  // Injected blob client for blob storage downloads
    retryConfig: {
      maxRetries: 3,
      baseDelay: 1000,
      maxDelay: 30000,
      enableLogging: false,
      logger: { log: vi.fn() },
    },
    logger: { log: vi.fn() },
    ...overrides,
  };
}

// Helper to create file metadata for tests that never reach decryption
function createFileMetadata(overrides?: Partial<FileMetadata>): FileMetadata {
  return {
    hash: 'a'.repeat(64),
    size: 16,
    iv: 'test-iv-12345678',
    authTag: 'test-auth-tag-16b',
    compressed: false,
    encryptedFilename: 'encrypted-filename-base64url',
    filenameIV: 'filename-iv-1234',
    filenameAuthTag: 'filename-auth-16',
    ...overrides,
  };
}

/** One encrypted file as a verified capsa describes it, with the blob that is stored for it. */
interface TestFile {
  masterKey: Buffer;
  content: Buffer;
  /** The encrypted blob: the ciphertext only, the bytes `metadata.hash` is the SHA-256 of. */
  blob: Buffer;
  metadata: FileMetadata;
}

/** Encrypts a file the way the builder does: optional gzip, AES-256-GCM, hash of the ciphertext. */
async function encryptedFile(
  content: Buffer,
  options: { filename?: string; compress?: boolean; masterKey?: Buffer } = {}
): Promise<TestFile> {
  const masterKey = options.masterKey ?? generateMasterKey();
  const plaintext = options.compress ? (await compressData(content)).compressedData : content;
  const encrypted = encryptAESRaw(plaintext, masterKey);
  const name = encryptAES(Buffer.from(options.filename ?? 'report.txt', 'utf-8'), masterKey);
  return {
    masterKey,
    content,
    blob: encrypted.encryptedData,
    metadata: {
      hash: computeHash(encrypted.encryptedData),
      size: encrypted.encryptedData.length,
      iv: encrypted.iv.toString('base64url'),
      authTag: encrypted.authTag.toString('base64url'),
      ...(options.compress ? { compressed: true, originalSize: content.length } : { compressed: false }),
      encryptedFilename: name.encryptedData,
      filenameIV: name.iv,
      filenameAuthTag: name.authTag,
    },
  };
}

/** Content that gzip makes smaller. */
function compressibleContent(length = 4096): Buffer {
  return Buffer.from('capsara '.repeat(Math.ceil(length / 8)).slice(0, length), 'utf-8');
}

/** Makes the download URL request succeed and blob storage return `blob`, as an ArrayBuffer. */
function serveBlob(options: DownloadServiceOptions, blob: Buffer): void {
  (options.axiosInstance.get as Mock).mockResolvedValue({
    data: { fileId: 'file_123.enc', downloadUrl: 'https://blob.storage.com/f', expiresAt: '2025-12-31T23:59:59Z' },
  });
  (options.blobClient.get as Mock).mockResolvedValue({ data: new Uint8Array(blob).buffer });
}

describe('DownloadService', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
    // Undoes any spy a test placed on Math.random
    vi.restoreAllMocks();
  });

  describe('constructor', () => {
    it('should create service with options', () => {
      const options = createDefaultOptions();
      const service = new DownloadService(options);

      expect(service).toBeInstanceOf(DownloadService);
    });
  });

  describe('getFileDownloadUrl', () => {
    it('should get download URL for file', async () => {
      const options = createDefaultOptions();
      const mockResponse = {
        data: {
          fileId: 'file_123.enc',
          downloadUrl: 'https://blob.storage.com/files/file_123',
          expiresAt: '2025-12-31T23:59:59Z',
        },
      };

      (options.axiosInstance.get as Mock).mockResolvedValue(mockResponse);

      const service = new DownloadService(options);
      const result = await service.getFileDownloadUrl(CAPSA_ID, 'file_123.enc');

      expect(result.downloadUrl).toBe('https://blob.storage.com/files/file_123');
      expect(result.expiresAt).toBe('2025-12-31T23:59:59Z');
      expect(options.axiosInstance.get).toHaveBeenCalledWith(
        `/api/capsas/${CAPSA_ID}/files/file_123.enc/download`,
        { params: { expires: 60 } }
      );
    });

    it('should use custom expiration time', async () => {
      const options = createDefaultOptions();
      const mockResponse = {
        data: {
          fileId: 'file_123.enc',
          downloadUrl: 'https://blob.storage.com/files/file_123',
          expiresAt: '2025-12-31T23:59:59Z',
        },
      };

      (options.axiosInstance.get as Mock).mockResolvedValue(mockResponse);

      const service = new DownloadService(options);
      await service.getFileDownloadUrl(CAPSA_ID, 'file_123.enc', 30);

      expect(options.axiosInstance.get).toHaveBeenCalledWith(
        `/api/capsas/${CAPSA_ID}/files/file_123.enc/download`,
        { params: { expires: 30 } }
      );
    });

    it('should clamp an expiration above 60 minutes to 60', async () => {
      const options = createDefaultOptions();
      (options.axiosInstance.get as Mock).mockResolvedValue({
        data: { fileId: 'file_123.enc', downloadUrl: 'https://blob.storage.com/files/file_123', expiresAt: '2025-12-31T23:59:59Z' },
      });

      const service = new DownloadService(options);
      await service.getFileDownloadUrl(CAPSA_ID, 'file_123.enc', 120);

      expect(options.axiosInstance.get).toHaveBeenCalledWith(
        `/api/capsas/${CAPSA_ID}/files/file_123.enc/download`,
        { params: { expires: 60 } }
      );
    });

    it('should clamp an expiration below 1 minute to 1', async () => {
      const options = createDefaultOptions();
      (options.axiosInstance.get as Mock).mockResolvedValue({
        data: { fileId: 'file_123.enc', downloadUrl: 'https://blob.storage.com/files/file_123', expiresAt: '2025-12-31T23:59:59Z' },
      });

      const service = new DownloadService(options);
      await service.getFileDownloadUrl(CAPSA_ID, 'file_123.enc', 0);

      expect(options.axiosInstance.get).toHaveBeenCalledWith(
        `/api/capsas/${CAPSA_ID}/files/file_123.enc/download`,
        { params: { expires: 1 } }
      );
    });

    it('should expose the server code verbatim', async () => {
      const options = createDefaultOptions();
      (options.axiosInstance.get as Mock).mockRejectedValue({
        response: { status: 404, data: { error: { code: 'FILE_NOT_FOUND', message: 'File not found' } } },
      });

      const service = new DownloadService(options);

      await expect(service.getFileDownloadUrl(CAPSA_ID, 'file_123.enc')).rejects.toMatchObject({
        name: 'CapsaraCapsaError',
        code: 'FILE_NOT_FOUND',
        statusCode: 404,
      });
    });

    it.each([
      ['HTML text', '<html>gateway</html>'],
      ['JSON null', null],
      ['an array', [{ downloadUrl: 'https://blob' }]],
    ])('throws INVALID_RESPONSE for a 2xx body that is %s', async (_label, body) => {
      const options = createDefaultOptions();
      (options.axiosInstance.get as Mock).mockResolvedValue({ status: 200, data: body });

      const service = new DownloadService(options);
      const error = await service.getFileDownloadUrl(CAPSA_ID, 'file_123.enc').catch((e: unknown) => e);

      expect(error).toBeInstanceOf(CapsaraCapsaError);
      expect(error).toMatchObject({ code: 'INVALID_RESPONSE', statusCode: 0, details: { capsaId: CAPSA_ID, fileId: 'file_123.enc' } });
    });

    it.each<[string, Record<string, unknown>]>([
      ['no downloadUrl', { fileId: 'file_123.enc', expiresAt: '2025-12-31T23:59:59Z' }],
      ['a downloadUrl that is not a string', { fileId: 'file_123.enc', downloadUrl: 42, expiresAt: '2025-12-31T23:59:59Z' }],
      ['a null downloadUrl', { fileId: 'file_123.enc', downloadUrl: null, expiresAt: '2025-12-31T23:59:59Z' }],
    ])('throws INVALID_RESPONSE for an object body with %s and never calls blob storage', async (_label, body) => {
      const options = createDefaultOptions({ retryConfig: { maxRetries: 0, baseDelay: 1, maxDelay: 1, enableLogging: false, logger: { log: vi.fn() } } });
      (options.axiosInstance.get as Mock).mockResolvedValue({ status: 200, data: body });
      // Blob storage would answer: the refusal must come from the response check, not from here
      (options.blobClient.get as Mock).mockResolvedValue({ data: new Uint8Array(16).buffer });

      const service = new DownloadService(options);

      const urlError = await service.getFileDownloadUrl(CAPSA_ID, 'file_123.enc').catch((e: unknown) => e);
      expect(urlError).toBeInstanceOf(CapsaraCapsaError);
      expect(urlError).toMatchObject({ code: 'INVALID_RESPONSE', statusCode: 0, details: { capsaId: CAPSA_ID, fileId: 'file_123.enc' } });

      const downloadError = await service
        .downloadAndDecryptFile(CAPSA_ID, 'file_123.enc', Buffer.alloc(32), createFileMetadata())
        .catch((e: unknown) => e);
      expect(downloadError).toBeInstanceOf(CapsaraCapsaError);
      expect(downloadError).toMatchObject({ code: 'INVALID_RESPONSE', statusCode: 0 });

      const encryptedError = await service.downloadEncryptedFile(CAPSA_ID, 'file_123.enc').catch((e: unknown) => e);
      expect(encryptedError).toBeInstanceOf(CapsaraCapsaError);
      expect(encryptedError).toMatchObject({ code: 'INVALID_RESPONSE', statusCode: 0 });

      expect(options.blobClient.get).not.toHaveBeenCalled();
    });

    it.each([
      ['an ID with a path separator', 'capsa_AAAAAAAAAAAAAAAAAAAA/x'],
      ['an ID with dot segments', '../accounts/me'],
      ['an ID with a query', 'capsa_AAAAAAAAAAAAAAAAAAAAAA?x=1'],
      ['an ID that is too short', 'capsa_123'],
      ['an ID that is too long', 'capsa_AAAAAAAAAAAAAAAAAAAAAAA'],
      ['an empty ID', ''],
    ])('refuses %s with VALIDATION_ERROR before any request', async (_label, capsaId) => {
      const options = createDefaultOptions();
      const service = new DownloadService(options);
      const expected = { name: 'CapsaraError', code: 'VALIDATION_ERROR', statusCode: 0, message: INVALID_CAPSA_ID_MESSAGE };

      await expect(service.getFileDownloadUrl(capsaId, 'file_123.enc')).rejects.toMatchObject(expected);
      await expect(service.downloadEncryptedFile(capsaId, 'file_123.enc')).rejects.toMatchObject(expected);
      await expect(
        service.downloadAndDecryptFile(capsaId, 'file_123.enc', Buffer.alloc(32), createFileMetadata())
      ).rejects.toMatchObject(expected);

      expect(options.axiosInstance.get).not.toHaveBeenCalled();
      expect(options.blobClient.get).not.toHaveBeenCalled();
    });

    it.each(['', 'file_123', '../../audit?x=1#y z', 'file_a/b.enc', 'file_a.enc\n', `file_${'a'.repeat(100)}.enc`])(
      'refuses the file ID %j with VALIDATION_ERROR before any request',
      async (fileId) => {
        const options = createDefaultOptions();
        const service = new DownloadService(options);
        const metadata = (await encryptedFile(Buffer.from('x'))).metadata;

        for (const call of [
          () => service.getFileDownloadUrl(CAPSA_ID, fileId),
          () => service.downloadEncryptedFile(CAPSA_ID, fileId),
          () => service.downloadAndDecryptFile(CAPSA_ID, fileId, Buffer.alloc(32), metadata),
        ]) {
          await expect(call()).rejects.toMatchObject({ code: 'VALIDATION_ERROR', statusCode: 0, message: INVALID_FILE_ID_MESSAGE });
        }
        expect(options.axiosInstance.get).not.toHaveBeenCalled();
        expect(options.blobClient.get).not.toHaveBeenCalled();
      }
    );

    it('checks the capsa ID before the file ID', async () => {
      const options = createDefaultOptions();
      await expect(new DownloadService(options).getFileDownloadUrl('capsa_123', 'not a file id')).rejects.toMatchObject({
        message: INVALID_CAPSA_ID_MESSAGE,
      });
    });

    it('should tolerate a body that is not in the standard shape', async () => {
      const options = createDefaultOptions();
      (options.axiosInstance.get as Mock).mockRejectedValue({ response: { status: 404, data: { message: 'File not found' } } });

      const service = new DownloadService(options);

      await expect(service.getFileDownloadUrl(CAPSA_ID, 'file_123.enc')).rejects.toMatchObject({
        code: 'HTTP_404',
        message: 'Not Found',
      });
    });
  });

  describe('downloadEncryptedFile', () => {
    it('should download encrypted file', async () => {
      const options = createDefaultOptions();
      const downloadUrl = 'https://blob.storage.com/files/file_123';

      // Mock getFileDownloadUrl response
      (options.axiosInstance.get as Mock).mockResolvedValue({
        data: {
          fileId: 'file_123.enc',
          downloadUrl,
          expiresAt: '2025-12-31T23:59:59Z',
        },
      });

      // Mock blob client download - use Uint8Array for proper ArrayBuffer
      const encryptedData = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
      (options.blobClient.get as Mock).mockResolvedValue({
        data: encryptedData.buffer,
      });

      const service = new DownloadService(options);
      const result = await service.downloadEncryptedFile(CAPSA_ID, 'file_123.enc');

      expect(Buffer.isBuffer(result)).toBe(true);
      expect(result.length).toBe(8);
      expect(options.blobClient.get).toHaveBeenCalledWith(downloadUrl, { responseType: 'stream' });
    });
  });

  describe('downloadAndDecryptFile', () => {
    // Real encryption, hashing and gzip: nothing here waits on a timer
    beforeEach(() => {
      vi.useRealTimers();
    });

    it('should return a safe file name alongside the original', async () => {
      const options = createDefaultOptions();
      const file = await encryptedFile(Buffer.from('plain'), { filename: '../../.ssh/authorized_keys' });
      serveBlob(options, file.blob);

      const service = new DownloadService(options);
      const result = await service.downloadAndDecryptFile(CAPSA_ID, 'file_456.enc', file.masterKey, file.metadata);

      expect(result.filename).toBe('../../.ssh/authorized_keys');
      expect(result.safeFilename).toBe('authorized_keys');
    });

    it('should download and decrypt file', async () => {
      const options = createDefaultOptions();
      const file = await encryptedFile(Buffer.from('decrypted-content'), { filename: 'original-filename.txt' });
      serveBlob(options, file.blob);

      const service = new DownloadService(options);
      const result = await service.downloadAndDecryptFile(CAPSA_ID, 'file_456.enc', file.masterKey, file.metadata);

      expect(result.data).toEqual(Buffer.from('decrypted-content'));
      expect(result.filename).toBe('original-filename.txt');
      expect(options.axiosInstance.get).toHaveBeenCalledWith(
        `/api/capsas/${CAPSA_ID}/files/file_456.enc/download`,
        { params: { expires: 60 } }
      );
      // The transfer is bounded by the signed size of the encrypted blob
      expect(file.metadata.size).toBe(file.blob.length);
      expect(options.blobClient.get).toHaveBeenCalledWith('https://blob.storage.com/f', { responseType: 'stream' });
    });

    it('abandons a transfer the moment it passes the signed size: FILE_HASH_MISMATCH, nothing more read, nothing hashed', async () => {
      const options = createDefaultOptions({ retryConfig: { maxRetries: 0, baseDelay: 1, maxDelay: 1, enableLogging: false, logger: { log: vi.fn() } } });
      const file = await encryptedFile(Buffer.from('signed content'));
      serveBlob(options, file.blob);
      // A body that never ends: it can only stop because the reader stops it
      let chunksRead = 0;
      let destroyed = false;
      const endless = {
        destroy: () => {
          destroyed = true;
        },
        async *[Symbol.asyncIterator]() {
          for (;;) {
            chunksRead++;
            yield Buffer.alloc(4, 1);
          }
        },
      };
      (options.blobClient.get as Mock).mockResolvedValue({ data: endless });
      const hash = vi.spyOn(primitives, 'computeHash');

      const error = await new DownloadService(options)
        .downloadAndDecryptFile(CAPSA_ID, 'file_123.enc', file.masterKey, file.metadata)
        .catch((e: unknown) => e);

      expect(error).toBeInstanceOf(CapsaraCapsaError);
      expect(error).toMatchObject({
        code: 'FILE_HASH_MISMATCH',
        statusCode: 0,
        message: SUITE_MESSAGES.FILE_HASH_MISMATCH,
        details: { capsaId: CAPSA_ID, fileId: 'file_123.enc' },
      });
      expect((error as CapsaraCapsaError).details).not.toHaveProperty('originalError');
      // It stopped at the first chunk that took the count past the signed size
      expect(chunksRead).toBe(Math.floor(file.metadata.size / 4) + 1);
      expect(destroyed).toBe(true);
      expect(hash).not.toHaveBeenCalled();
    });

    it('reads a streamed body of exactly the signed size', async () => {
      const options = createDefaultOptions();
      const file = await encryptedFile(Buffer.from('signed content'));
      serveBlob(options, file.blob);
      const half = Math.floor(file.blob.length / 2);
      const stream = {
        async *[Symbol.asyncIterator]() {
          yield file.blob.subarray(0, half);
          yield file.blob.subarray(half);
        },
      };
      (options.blobClient.get as Mock).mockResolvedValue({ data: stream });

      const result = await new DownloadService(options).downloadAndDecryptFile(CAPSA_ID, 'file_123.enc', file.masterKey, file.metadata);

      expect(result.data).toEqual(Buffer.from('signed content'));
    });

    describe('a download that stalls', () => {
      const CLIENT_TIMEOUT = 12345;
      const noRetries = { maxRetries: 0, baseDelay: 1, maxDelay: 1, enableLogging: false, logger: { log: vi.fn() } };

      /**
       * A fake response body. It yields the given chunks, then either ends or, when `stalls`, never
       * answers again until it is destroyed. Calling the saved idle callback stands in for the socket
       * going quiet, so no clock time passes.
       */
      function createFakeStream(chunks: Buffer[], options: { stalls: boolean; hasIdleTimer?: boolean }) {
        let idleCallback: (() => void) | undefined;
        let failPendingRead: ((error: Error) => void) | undefined;
        const destroy = vi.fn((error?: Error) => {
          if (error) {
            failPendingRead?.(error);
          }
        });
        const setTimeout = vi.fn((_ms: number, callback: () => void) => {
          idleCallback = callback;
        });
        let next = 0;
        const iterator: AsyncIterator<Buffer> = {
          next: () => {
            const chunk = chunks[next];
            if (chunk !== undefined) {
              next++;
              return Promise.resolve({ value: chunk, done: false });
            }
            if (!options.stalls) {
              return Promise.resolve({ value: undefined, done: true });
            }
            return new Promise<IteratorResult<Buffer>>((_resolve, reject) => {
              failPendingRead = reject;
            });
          },
        };
        const stream = {
          destroy,
          ...(options.hasIdleTimer === false ? {} : { setTimeout }),
          [Symbol.asyncIterator]: () => iterator,
        };
        return {
          stream,
          destroy,
          setTimeout,
          fireIdleCallback: () => {
            idleCallback?.();
          },
        };
      }

      /** Lets pending promise work run, with no timers involved. */
      async function turns(): Promise<void> {
        for (let i = 0; i < 50; i++) {
          await Promise.resolve();
        }
      }

      function serveStream(options: DownloadServiceOptions, stream: unknown): void {
        (options.axiosInstance.get as Mock).mockResolvedValue({
          data: { fileId: 'file_123.enc', downloadUrl: 'https://blob.storage.com/f', expiresAt: '2025-12-31T23:59:59Z' },
        });
        (options.blobClient.get as Mock).mockResolvedValue({ data: stream });
      }

      function setClientTimeout(options: DownloadServiceOptions, timeout: number): void {
        Object.assign(options.blobClient.defaults, { timeout });
      }

      it('arms the idle timer with the blob client\'s configured timeout', async () => {
        const options = createDefaultOptions({ retryConfig: noRetries });
        setClientTimeout(options, CLIENT_TIMEOUT);
        const file = await encryptedFile(Buffer.from('signed content'));
        const fake = createFakeStream([file.blob.subarray(0, 4)], { stalls: true });
        serveStream(options, fake.stream);

        const pending = new DownloadService(options)
          .downloadAndDecryptFile(CAPSA_ID, 'file_123.enc', file.masterKey, file.metadata)
          .catch((e: unknown) => e);
        await turns();

        expect(fake.setTimeout).toHaveBeenCalledTimes(1);
        expect(fake.setTimeout).toHaveBeenCalledWith(CLIENT_TIMEOUT, expect.any(Function));

        // End the stalled read so nothing is left pending
        fake.fireIdleCallback();
        await pending;
      });

      it('destroys the stream and fails the download with DOWNLOAD_FAILED when the idle timer fires, hashing nothing', async () => {
        const options = createDefaultOptions({ retryConfig: noRetries });
        setClientTimeout(options, CLIENT_TIMEOUT);
        const file = await encryptedFile(Buffer.from('signed content'));
        const fake = createFakeStream([file.blob.subarray(0, 4)], { stalls: true });
        serveStream(options, fake.stream);
        const hash = vi.spyOn(primitives, 'computeHash');

        const pending = new DownloadService(options)
          .downloadAndDecryptFile(CAPSA_ID, 'file_123.enc', file.masterKey, file.metadata)
          .catch((e: unknown) => e);
        await turns();
        fake.fireIdleCallback();
        const error = await pending;

        const destroyedWith = fake.destroy.mock.calls[0]?.[0];
        expect(destroyedWith).toBeInstanceOf(Error);
        expect(destroyedWith).toMatchObject({ message: 'The download stalled', code: 'ETIMEDOUT' });
        expect(error).toBeInstanceOf(CapsaraCapsaError);
        expect(error).toMatchObject({
          code: 'DOWNLOAD_FAILED',
          statusCode: 0,
          details: { capsaId: CAPSA_ID, fileId: 'file_123.enc', originalError: 'The download stalled' },
        });
        expect((error as CapsaraCapsaError).code).not.toBe('FILE_HASH_MISMATCH');
        expect(hash).not.toHaveBeenCalled();
        expect(options.blobClient.get).toHaveBeenCalledTimes(1);
      });

      it('fetches the file again after a stall when retries are allowed', async () => {
        // Only the back-off timer is faked; the crypto and gzip work here stay on real timers.
        // The suite's afterEach puts real timers back, even when this test fails.
        vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
        const options = createDefaultOptions({
          retryConfig: { maxRetries: 1, baseDelay: 1, maxDelay: 1, enableLogging: false, logger: { log: vi.fn() } },
        });
        setClientTimeout(options, CLIENT_TIMEOUT);
        const file = await encryptedFile(Buffer.from('signed content'));
        const stalled = createFakeStream([file.blob.subarray(0, 4)], { stalls: true });
        const healthy = createFakeStream([file.blob], { stalls: false });
        (options.axiosInstance.get as Mock).mockResolvedValue({
          data: { fileId: 'file_123.enc', downloadUrl: 'https://blob.storage.com/f', expiresAt: '2025-12-31T23:59:59Z' },
        });
        (options.blobClient.get as Mock)
          .mockResolvedValueOnce({ data: stalled.stream })
          .mockResolvedValueOnce({ data: healthy.stream });

        const pending = new DownloadService(options).downloadAndDecryptFile(CAPSA_ID, 'file_123.enc', file.masterKey, file.metadata);
        await turns();
        stalled.fireIdleCallback();
        // The back-off wait runs on the faked timer
        await vi.advanceTimersByTimeAsync(1);
        const result = await pending;

        expect(options.blobClient.get).toHaveBeenCalledTimes(2);
        expect(healthy.setTimeout).toHaveBeenCalledWith(CLIENT_TIMEOUT, expect.any(Function));
        expect(result.data).toEqual(Buffer.from('signed content'));
      });

      it.each([
        { name: 'has no timeout setting', timeout: undefined },
        { name: 'has a timeout of zero', timeout: 0 },
      ])('arms no idle timer when the blob client $name, and a complete body downloads', async ({ timeout }) => {
        const options = createDefaultOptions();
        if (timeout !== undefined) {
          setClientTimeout(options, timeout);
        }
        const file = await encryptedFile(Buffer.from('signed content'));
        const fake = createFakeStream([file.blob], { stalls: false });
        serveStream(options, fake.stream);

        const result = await new DownloadService(options).downloadAndDecryptFile(CAPSA_ID, 'file_123.enc', file.masterKey, file.metadata);

        expect(fake.setTimeout).not.toHaveBeenCalled();
        expect(result.data).toEqual(Buffer.from('signed content'));
      });

      it('reads a stream that has no idle timer method normally even when the client has a timeout', async () => {
        const options = createDefaultOptions();
        setClientTimeout(options, CLIENT_TIMEOUT);
        const file = await encryptedFile(Buffer.from('signed content'));
        const half = Math.floor(file.blob.length / 2);
        const fake = createFakeStream([file.blob.subarray(0, half), file.blob.subarray(half)], { stalls: false, hasIdleTimer: false });
        serveStream(options, fake.stream);

        const result = await new DownloadService(options).downloadAndDecryptFile(CAPSA_ID, 'file_123.enc', file.masterKey, file.metadata);

        expect(fake.stream).not.toHaveProperty('setTimeout');
        expect(fake.setTimeout).not.toHaveBeenCalled();
        expect(result.data).toEqual(Buffer.from('signed content'));
      });

      it('arms the same idle timer when only the encrypted bytes are downloaded, and fails with DOWNLOAD_FAILED caused by the stall error', async () => {
        const options = createDefaultOptions({ retryConfig: noRetries });
        setClientTimeout(options, CLIENT_TIMEOUT);
        const fake = createFakeStream([Buffer.alloc(4, 1)], { stalls: true });
        serveStream(options, fake.stream);

        const pending = new DownloadService(options).downloadEncryptedFile(CAPSA_ID, 'file_123.enc').catch((e: unknown) => e);
        await turns();

        expect(fake.setTimeout).toHaveBeenCalledTimes(1);
        expect(fake.setTimeout).toHaveBeenCalledWith(CLIENT_TIMEOUT, expect.any(Function));

        fake.fireIdleCallback();
        const error = await pending;

        // The transport failure is wrapped, with the stall error kept as the cause
        expect(error).toBeInstanceOf(CapsaraCapsaError);
        expect(error).toMatchObject({
          code: 'DOWNLOAD_FAILED',
          statusCode: 0,
          message: `Failed to download file file_123.enc from capsa ${CAPSA_ID}: The download stalled`,
          details: { capsaId: CAPSA_ID, fileId: 'file_123.enc', originalError: 'The download stalled' },
        });
        const cause = (error as CapsaraCapsaError).cause;
        expect(cause).toMatchObject({ message: 'The download stalled', code: 'ETIMEDOUT' });
        expect(fake.destroy.mock.calls[0]?.[0]).toBe(cause);
      });
    });

    it('does not depend on how the HTTP library words its own size error', async () => {
      const options = createDefaultOptions({ retryConfig: { maxRetries: 0, baseDelay: 1, maxDelay: 1, enableLogging: false, logger: { log: vi.fn() } } });
      const file = await encryptedFile(Buffer.from('signed content'));
      serveBlob(options, file.blob);
      // An error that merely mentions a size limit is a transport failure like any other
      (options.blobClient.get as Mock).mockRejectedValue(
        Object.assign(new Error('maxContentLength size of 1 exceeded'), { code: 'ERR_BAD_RESPONSE' })
      );

      await expect(
        new DownloadService(options).downloadAndDecryptFile(CAPSA_ID, 'file_123.enc', file.masterKey, file.metadata)
      ).rejects.toMatchObject({ code: 'DOWNLOAD_FAILED' });
    });

    it('applies the blob client\'s own limit when no signed size is known', async () => {
      const options = createDefaultOptions();
      (options.axiosInstance.get as Mock).mockResolvedValue({
        data: { downloadUrl: 'https://blob.storage.com/f', expiresAt: '2025-12-31T23:59:59Z' },
      });
      (options.blobClient as unknown as { defaults: { maxContentLength: number } }).defaults = { maxContentLength: 8 };
      (options.blobClient.get as Mock).mockResolvedValue({ data: Buffer.alloc(9) });

      const tooLong = await new DownloadService(options).downloadEncryptedFile(CAPSA_ID, 'file_123.enc').catch((e: unknown) => e);
      expect(tooLong).toBeInstanceOf(CapsaraCapsaError);
      expect(tooLong).toMatchObject({ code: 'DOWNLOAD_FAILED', statusCode: 0 });
      expect((tooLong as CapsaraCapsaError).message).toMatch(/longer than 8 bytes/);
      expect(((tooLong as CapsaraCapsaError).cause as Error).message).toMatch(/longer than 8 bytes/);
      (options.blobClient.get as Mock).mockResolvedValue({ data: Buffer.alloc(8) });
      await expect(new DownloadService(options).downloadEncryptedFile(CAPSA_ID, 'file_123.enc')).resolves.toHaveLength(8);
    });

    it('refuses a blob whose length is not the signed size even when the stated hash is its own', async () => {
      const options = createDefaultOptions();
      const file = await encryptedFile(Buffer.from('signed content'));
      const longer = Buffer.concat([file.blob, Buffer.from([0])]);
      serveBlob(options, longer);

      // The hash matches the served bytes, so only the size check can refuse them
      await expect(
        new DownloadService(options).downloadAndDecryptFile(CAPSA_ID, 'file_123.enc', file.masterKey, {
          ...file.metadata,
          hash: computeHash(longer),
        })
      ).rejects.toMatchObject({ name: 'CapsaraCapsaError', code: 'FILE_HASH_MISMATCH', statusCode: 0 });
    });

    it('should not change the master key it is given', async () => {
      const options = createDefaultOptions();
      const file = await encryptedFile(Buffer.from('content'));
      const before = Buffer.from(file.masterKey);
      serveBlob(options, file.blob);

      await new DownloadService(options).downloadAndDecryptFile(CAPSA_ID, 'file_123.enc', file.masterKey, file.metadata);

      expect(file.masterKey).toEqual(before);
    });

    it('should handle compressed files', async () => {
      const options = createDefaultOptions();
      const content = compressibleContent();
      const file = await encryptedFile(content, { compress: true });
      serveBlob(options, file.blob);

      const service = new DownloadService(options);
      const result = await service.downloadAndDecryptFile(CAPSA_ID, 'file_123.enc', file.masterKey, file.metadata);

      expect(file.blob.length).toBeLessThan(content.length);
      expect(result.data).toEqual(content);
    });

    it('should download and decrypt the files of a real capsa from its verified metadata', async () => {
      const text = compressibleContent(2048);
      const small = Buffer.from('too small to compress');
      const capsa = await buildTestCapsa({
        files: [
          { filename: 'large.txt', content: text },
          { filename: 'small.txt', content: small },
        ],
      });
      const response = capsa.response();
      const decrypted = decryptCapsa(response, testKeyBundle(1).privateKeyBundle, {
        requestedId: response.id,
        partyId: capsa.recipientId,
      });
      expect(decrypted.files[0]?.compressed).toBe(true);
      expect(decrypted.files[0]?.originalSize).toBe(text.length);
      expect(decrypted.files[1]?.compressed).not.toBe(true);

      const expected = [
        { content: text, filename: 'large.txt' },
        { content: small, filename: 'small.txt' },
      ];
      for (const [index, file] of decrypted.files.entries()) {
        const options = createDefaultOptions();
        serveBlob(options, capsa.built.files[index]!.data);

        const result = await new DownloadService(options).downloadAndDecryptFile(
          response.id,
          file.fileId,
          decrypted._masterKey,
          file
        );

        expect(result.data).toEqual(expected[index]!.content);
        expect(result.filename).toBe(expected[index]!.filename);
      }
    });

    describe('the signed hash', () => {
      const hashMismatch = {
        name: 'CapsaraCapsaError',
        code: 'FILE_HASH_MISMATCH',
        statusCode: 0,
        message: SUITE_MESSAGES.FILE_HASH_MISMATCH,
        details: { capsaId: CAPSA_ID, fileId: 'file_123.enc' },
      };

      async function downloadOf(blob: Buffer, file: TestFile): Promise<unknown> {
        const options = createDefaultOptions();
        serveBlob(options, blob);
        return new DownloadService(options)
          .downloadAndDecryptFile(CAPSA_ID, 'file_123.enc', file.masterKey, file.metadata)
          .catch((e: unknown) => e);
      }

      it('refuses a blob with one changed byte as FILE_HASH_MISMATCH, not wrapped as DOWNLOAD_FAILED', async () => {
        const file = await encryptedFile(Buffer.from('signed content'));
        const changed = Buffer.from(file.blob);
        changed[0] = changed[0]! ^ 0x01;

        const error = await downloadOf(changed, file);

        expect(error).toBeInstanceOf(CapsaraCapsaError);
        expect(error).toMatchObject(hashMismatch);
        expect((error as CapsaraCapsaError).details).not.toHaveProperty('originalError');
      });

      it('refuses a valid blob of another file under the same master key', async () => {
        const file = await encryptedFile(Buffer.from('signed content'));
        const other = await encryptedFile(Buffer.from('other content'), { masterKey: file.masterKey });
        // The blob the server swapped in would decrypt with the other file's IV and tag
        const swapped = { ...file, metadata: { ...other.metadata, hash: file.metadata.hash } };

        expect(await downloadOf(other.blob, swapped)).toMatchObject(hashMismatch);
      });

      it.each<[string, (blob: Buffer) => Buffer]>([
        ['a truncated blob', (blob) => blob.subarray(0, blob.length - 1)],
        ['a blob with a byte appended', (blob) => Buffer.concat([blob, Buffer.from([0])])],
        ['an empty blob', () => Buffer.alloc(0)],
      ])('refuses %s as FILE_HASH_MISMATCH', async (_label, change) => {
        const file = await encryptedFile(Buffer.from('signed content'));

        expect(await downloadOf(change(file.blob), file)).toMatchObject(hashMismatch);
      });

      it('refuses the right blob when the metadata states another hash', async () => {
        const file = await encryptedFile(Buffer.from('signed content'));
        const wrongHash = { ...file, metadata: { ...file.metadata, hash: 'a'.repeat(64) } };

        expect(await downloadOf(file.blob, wrongHash)).toMatchObject(hashMismatch);
      });

      it('compares the hash as lowercase hex: an uppercase hash is not the signed one', async () => {
        const file = await encryptedFile(Buffer.from('signed content'));
        const upper = { ...file, metadata: { ...file.metadata, hash: file.metadata.hash.toUpperCase() } };

        expect(await downloadOf(file.blob, upper)).toMatchObject(hashMismatch);
      });

      it('checks the hash before the compression limits', async () => {
        const file = await encryptedFile(compressibleContent(), { compress: true });
        const changed = Buffer.from(file.blob);
        changed[changed.length - 1] = changed[changed.length - 1]! ^ 0xff;
        const noSize = { ...file, metadata: { ...file.metadata, originalSize: undefined } };

        expect(await downloadOf(changed, noSize)).toMatchObject(hashMismatch);
      });
    });

    describe('decryption and decompression failures', () => {
      const downloadFailed = {
        name: 'CapsaraCapsaError',
        code: 'DOWNLOAD_FAILED',
        statusCode: 0,
        message: SUITE_MESSAGES.DOWNLOAD_FAILED,
        details: { capsaId: CAPSA_ID, fileId: 'file_123.enc' },
      };

      async function downloadOf(
        file: TestFile,
        metadata: FileMetadata = file.metadata,
        overrides?: Partial<DownloadServiceOptions>,
        masterKey: Buffer = file.masterKey
      ): Promise<unknown> {
        const options = createDefaultOptions(overrides);
        serveBlob(options, file.blob);
        return new DownloadService(options)
          .downloadAndDecryptFile(CAPSA_ID, 'file_123.enc', masterKey, metadata)
          .catch((e: unknown) => e);
      }

      it('reports the signed blob that does not open under the master key as DOWNLOAD_FAILED', async () => {
        const file = await encryptedFile(Buffer.from('content'));

        const error = await downloadOf(file, file.metadata, undefined, generateMasterKey());

        expect(error).toBeInstanceOf(CapsaraCapsaError);
        expect(error).toMatchObject(downloadFailed);
      });

      it('reports an authentication tag that is not the file\'s as DOWNLOAD_FAILED', async () => {
        const file = await encryptedFile(Buffer.from('content'));
        const other = await encryptedFile(Buffer.from('other'), { masterKey: file.masterKey });

        expect(await downloadOf(file, { ...file.metadata, authTag: other.metadata.authTag })).toMatchObject(downloadFailed);
      });

      it.each<[string, Partial<FileMetadata>]>([
        ['an IV that is not base64url', { iv: 'not*base64url!!!' }],
        ['an IV of the wrong length', { iv: Buffer.alloc(16).toString('base64url') }],
        ['a tag of the wrong length', { authTag: Buffer.alloc(12).toString('base64url') }],
      ])('reports %s as DOWNLOAD_FAILED', async (_label, change) => {
        const file = await encryptedFile(Buffer.from('content'));

        expect(await downloadOf(file, { ...file.metadata, ...change })).toMatchObject(downloadFailed);
      });

      it('reports a compressed file whose originalSize is above maxDecompressedSize as DOWNLOAD_FAILED', async () => {
        const content = compressibleContent(4096);
        const file = await encryptedFile(content, { compress: true });

        expect(await downloadOf(file, file.metadata, { maxDecompressedSize: 4095 })).toMatchObject(downloadFailed);
      });

      it('accepts a compressed file whose originalSize is exactly maxDecompressedSize', async () => {
        const content = compressibleContent(4096);
        const file = await encryptedFile(content, { compress: true });

        expect(await downloadOf(file, file.metadata, { maxDecompressedSize: 4096 })).toMatchObject({ data: content });
      });

      it('does not apply maxDecompressedSize to a file that is not compressed', async () => {
        const content = compressibleContent(4096);
        const file = await encryptedFile(content);

        expect(await downloadOf(file, file.metadata, { maxDecompressedSize: 16 })).toMatchObject({ data: content });
      });

      it('uses the 1 GiB default limit when no maxDecompressedSize is given', async () => {
        expect(DEFAULT_MAX_DECOMPRESSED_SIZE).toBe(1024 * 1024 * 1024);
        const content = compressibleContent(4096);
        const file = await encryptedFile(content, { compress: true });

        expect(await downloadOf(file)).toMatchObject({ data: content });
        expect(
          await downloadOf(file, { ...file.metadata, originalSize: DEFAULT_MAX_DECOMPRESSED_SIZE + 1 })
        ).toMatchObject(downloadFailed);
      });

      it.each<[string, (realSize: number) => number]>([
        ['one byte smaller than the real content', (size) => size - 1],
        ['much smaller than the real content', () => 1],
        ['one byte larger than the real content', (size) => size + 1],
        ['much larger than the real content', (size) => size * 100],
      ])('reports a compressed file whose stated originalSize is %s as DOWNLOAD_FAILED', async (_label, stated) => {
        const content = compressibleContent(4096);
        const file = await encryptedFile(content, { compress: true });

        expect(await downloadOf(file, { ...file.metadata, originalSize: stated(content.length) })).toMatchObject(downloadFailed);
      });

      it.each<[string, number | undefined]>([
        ['no originalSize', undefined],
        ['an originalSize of 0', 0],
        ['a negative originalSize', -1],
        ['a fractional originalSize', 4096.5],
      ])('reports a compressed file with %s as DOWNLOAD_FAILED', async (_label, originalSize) => {
        const file = await encryptedFile(compressibleContent(4096), { compress: true });

        expect(await downloadOf(file, { ...file.metadata, originalSize })).toMatchObject(downloadFailed);
      });

      it('reports a decompression failure as DOWNLOAD_FAILED', async () => {
        // Encrypted without gzip, but the metadata says it is compressed
        const content = Buffer.from('this is not gzip data');
        const file = await encryptedFile(content);

        expect(
          await downloadOf(file, { ...file.metadata, compressed: true, originalSize: content.length })
        ).toMatchObject(downloadFailed);
      });

      it('reports a file name that does not open under the master key as DOWNLOAD_FAILED', async () => {
        const file = await encryptedFile(Buffer.from('content'));
        const other = await encryptedFile(Buffer.from('content'), { filename: 'other.txt', masterKey: file.masterKey });

        const error = await downloadOf(file, { ...file.metadata, filenameAuthTag: other.metadata.filenameAuthTag });

        expect(error).toBeInstanceOf(CapsaraCapsaError);
        expect(error).toMatchObject({
          code: 'DOWNLOAD_FAILED',
          statusCode: 0,
          details: { capsaId: CAPSA_ID, fileId: 'file_123.enc' },
        });
      });
    });

    it('should keep 410 ENVELOPE_EXPIRED from the download URL request as-is', async () => {
      const options = createDefaultOptions();
      const details = { status: 'expired', expiredAt: '2026-01-01T00:00:00.000Z' };
      (options.axiosInstance.get as Mock).mockRejectedValue({
        response: { status: 410, data: { error: { code: 'ENVELOPE_EXPIRED', message: 'Capsa has expired', details } } },
      });

      const service = new DownloadService(options);
      const error = await service
        .downloadAndDecryptFile(CAPSA_ID, 'file_123.enc', Buffer.alloc(32), createFileMetadata())
        .catch((e: unknown) => e);

      expect(error).toBeInstanceOf(CapsaraCapsaError);
      expect(error).toMatchObject({ code: 'ENVELOPE_EXPIRED', statusCode: 410, details });
      expect(options.blobClient.get).not.toHaveBeenCalled();
    });

    it('should keep 410 FILE_EXPIRED from the download URL request as-is', async () => {
      const options = createDefaultOptions();
      const details = { fileId: 'file_123.enc', expiredAt: '2026-01-01T00:00:00.000Z' };
      (options.axiosInstance.get as Mock).mockRejectedValue({
        response: { status: 410, data: { error: { code: 'FILE_EXPIRED', message: 'File has expired', details } } },
      });

      const service = new DownloadService(options);

      await expect(
        service.downloadAndDecryptFile(CAPSA_ID, 'file_123.enc', Buffer.alloc(32), createFileMetadata())
      ).rejects.toMatchObject({ name: 'CapsaraCapsaError', code: 'FILE_EXPIRED', statusCode: 410, details });
    });

    it('should keep 410 ENVELOPE_DELETED from the download URL request as-is', async () => {
      const options = createDefaultOptions();
      (options.axiosInstance.get as Mock).mockRejectedValue({
        response: { status: 410, data: { error: { code: 'ENVELOPE_DELETED', message: 'Deleted', details: { status: 'soft_deleted', deletedAt: '2026-01-01T00:00:00.000Z' } } } },
      });

      const service = new DownloadService(options);

      await expect(
        service.downloadAndDecryptFile(CAPSA_ID, 'file_123.enc', Buffer.alloc(32), createFileMetadata())
      ).rejects.toMatchObject({ code: 'ENVELOPE_DELETED', statusCode: 410 });
    });

    it('should wrap a blob storage failure as DOWNLOAD_FAILED', async () => {
      const options = createDefaultOptions();
      (options.axiosInstance.get as Mock).mockResolvedValue({
        data: { fileId: 'file_123.enc', downloadUrl: 'https://blob.storage.com/f', expiresAt: '2025-12-31T23:59:59Z' },
      });
      (options.blobClient.get as Mock).mockRejectedValue({ response: { status: 403, data: 'AuthenticationFailed' } });

      const service = new DownloadService(options);

      await expect(
        service.downloadAndDecryptFile(CAPSA_ID, 'file_123.enc', Buffer.alloc(32), createFileMetadata())
      ).rejects.toMatchObject({ code: 'DOWNLOAD_FAILED', statusCode: 0 });
    });

    function withDownloadUrl(options: DownloadServiceOptions): void {
      (options.axiosInstance.get as Mock).mockResolvedValue({
        data: { fileId: 'file_123.enc', downloadUrl: 'https://blob.storage.com/f', expiresAt: '2025-12-31T23:59:59Z' },
      });
    }

    it('reports NETWORK_ERROR, not DOWNLOAD_FAILED, when the download URL request cannot reach the API', async () => {
      const options = createDefaultOptions();
      (options.axiosInstance.get as Mock).mockRejectedValue({ request: {}, message: 'connect ECONNREFUSED' });

      const service = new DownloadService(options);
      const error = await service
        .downloadAndDecryptFile(CAPSA_ID, 'file_123.enc', Buffer.alloc(32), createFileMetadata())
        .catch((e: unknown) => e);

      expect(error).toBeInstanceOf(CapsaraCapsaError);
      expect(error).toMatchObject({ code: 'NETWORK_ERROR', statusCode: 0, details: { originalError: 'connect ECONNREFUSED' } });
      expect(options.blobClient.get).not.toHaveBeenCalled();
    });

    it('reports a download URL timeout as NETWORK_ERROR', async () => {
      const options = createDefaultOptions();
      (options.axiosInstance.get as Mock).mockRejectedValue({ request: {}, code: 'ECONNABORTED', message: 'timeout of 720000ms exceeded' });

      const service = new DownloadService(options);

      await expect(
        service.downloadAndDecryptFile(CAPSA_ID, 'file_123.enc', Buffer.alloc(32), createFileMetadata())
      ).rejects.toMatchObject({ name: 'CapsaraCapsaError', code: 'NETWORK_ERROR', statusCode: 0 });
    });

    it('passes an auth error from the download URL request through unchanged', async () => {
      const options = createDefaultOptions();
      const auth = new CapsaraAuthError('Refresh token revoked', 'INVALID_REFRESH_TOKEN', 401);
      (options.axiosInstance.get as Mock).mockRejectedValue(auth);

      const service = new DownloadService(options);

      await expect(
        service.downloadAndDecryptFile(CAPSA_ID, 'file_123.enc', Buffer.alloc(32), createFileMetadata())
      ).rejects.toBe(auth);
    });

    it('reports a blob non-2xx as DOWNLOAD_FAILED status 0 with the blob status only in originalError', async () => {
      const options = createDefaultOptions({ retryConfig: { maxRetries: 0, baseDelay: 1, maxDelay: 1, enableLogging: false, logger: { log: vi.fn() } } });
      withDownloadUrl(options);
      const blobError = Object.assign(new Error('Request failed with status code 403'), { response: { status: 403, data: 'AuthenticationFailed' } });
      (options.blobClient.get as Mock).mockRejectedValue(blobError);

      const service = new DownloadService(options);
      const error = await service
        .downloadAndDecryptFile(CAPSA_ID, 'file_123.enc', Buffer.alloc(32), createFileMetadata())
        .catch((e: unknown) => e);

      expect(error).toBeInstanceOf(CapsaraCapsaError);
      expect(error).toMatchObject({
        code: 'DOWNLOAD_FAILED',
        statusCode: 0,
        details: { capsaId: CAPSA_ID, fileId: 'file_123.enc', originalError: 'Request failed with status code 403' },
      });
    });

    it('reports a blob network failure as DOWNLOAD_FAILED, not NETWORK_ERROR', async () => {
      const options = createDefaultOptions({ retryConfig: { maxRetries: 0, baseDelay: 1, maxDelay: 1, enableLogging: false, logger: { log: vi.fn() } } });
      withDownloadUrl(options);
      (options.blobClient.get as Mock).mockRejectedValue(Object.assign(new Error('read ECONNRESET'), { code: 'ECONNRESET', request: {} }));

      const service = new DownloadService(options);

      await expect(
        service.downloadAndDecryptFile(CAPSA_ID, 'file_123.enc', Buffer.alloc(32), createFileMetadata())
      ).rejects.toMatchObject({
        code: 'DOWNLOAD_FAILED',
        statusCode: 0,
        details: { capsaId: CAPSA_ID, fileId: 'file_123.enc', originalError: 'read ECONNRESET' },
      });
    });
  });

  describe('retry logic', () => {
    it('should retry on 503 status', async () => {
      const options = createDefaultOptions();

      (options.axiosInstance.get as Mock).mockResolvedValue({
        data: {
          fileId: 'file_123.enc',
          downloadUrl: 'https://blob.storage.com/files/file_123',
          expiresAt: '2025-12-31T23:59:59Z',
        },
      });

      // First call fails with 503, second succeeds
      const successData = new Uint8Array([1, 2, 3, 4, 5]);
      (options.blobClient.get as Mock)
        .mockRejectedValueOnce({
          response: {
            status: 503,
            data: { error: { retryAfter: 1 } },
          },
        })
        .mockResolvedValueOnce({ data: successData.buffer });

      const service = new DownloadService(options);
      const resultPromise = service.downloadEncryptedFile(CAPSA_ID, 'file_123.enc');

      await vi.runAllTimersAsync();
      const result = await resultPromise;

      expect(Buffer.isBuffer(result)).toBe(true);
      expect(options.blobClient.get).toHaveBeenCalledTimes(2);
    });

    it('should retry on 429 status', async () => {
      const options = createDefaultOptions();

      (options.axiosInstance.get as Mock).mockResolvedValue({
        data: {
          fileId: 'file_123.enc',
          downloadUrl: 'https://blob.storage.com/files/file_123',
          expiresAt: '2025-12-31T23:59:59Z',
        },
      });

      const successData = new Uint8Array([1, 2, 3, 4, 5]);
      (options.blobClient.get as Mock)
        .mockRejectedValueOnce({
          response: {
            status: 429,
            data: {},
          },
        })
        .mockResolvedValueOnce({ data: successData.buffer });

      const service = new DownloadService(options);
      const resultPromise = service.downloadEncryptedFile(CAPSA_ID, 'file_123.enc');

      await vi.runAllTimersAsync();
      const result = await resultPromise;

      expect(Buffer.isBuffer(result)).toBe(true);
    });

    it('should stop retrying after max retries exceeded', async () => {
      const options = createDefaultOptions({
        retryConfig: {
          maxRetries: 2,
          baseDelay: 100,
          maxDelay: 1000,
          enableLogging: false,
          logger: { log: vi.fn() },
        },
      });

      (options.axiosInstance.get as Mock).mockResolvedValue({
        data: {
          fileId: 'file_123.enc',
          downloadUrl: 'https://blob.storage.com/files/file_123',
          expiresAt: '2025-12-31T23:59:59Z',
        },
      });

      const error = Object.assign(new Error('Request failed with status code 503'), {
        response: {
          status: 503,
          data: {},
        },
      });

      (options.blobClient.get as Mock).mockRejectedValue(error);

      const service = new DownloadService(options);
      const resultPromise = service.downloadEncryptedFile(CAPSA_ID, 'file_123.enc');
      const caught = resultPromise.catch((e: unknown) => e);

      await vi.runAllTimersAsync();

      const thrown = await caught;
      expect(thrown).toBeInstanceOf(CapsaraCapsaError);
      expect(thrown).toMatchObject({ code: 'DOWNLOAD_FAILED', statusCode: 0 });
      expect((thrown as CapsaraCapsaError).cause).toBe(error);
      expect(options.blobClient.get).toHaveBeenCalledTimes(3); // Initial + 2 retries
    });

    it('should not retry on non-retryable error', async () => {
      const options = createDefaultOptions();

      (options.axiosInstance.get as Mock).mockResolvedValue({
        data: {
          fileId: 'file_123.enc',
          downloadUrl: 'https://blob.storage.com/files/file_123',
          expiresAt: '2025-12-31T23:59:59Z',
        },
      });

      const error = Object.assign(new Error('Request failed with status code 400'), {
        response: {
          status: 400,
          data: { error: 'Bad request' },
        },
      });

      (options.blobClient.get as Mock).mockRejectedValue(error);

      const service = new DownloadService(options);

      const thrown = await service.downloadEncryptedFile(CAPSA_ID, 'file_123.enc').catch((e: unknown) => e);
      expect(thrown).toBeInstanceOf(CapsaraCapsaError);
      expect(thrown).toMatchObject({ code: 'DOWNLOAD_FAILED', statusCode: 0 });
      expect((thrown as CapsaraCapsaError).cause).toBe(error);
      expect(options.blobClient.get).toHaveBeenCalledTimes(1);
    });

    it('should log retry attempts when logging enabled', async () => {
      const logger = { log: vi.fn() };
      const options = createDefaultOptions({
        retryConfig: {
          maxRetries: 3,
          baseDelay: 100,
          maxDelay: 1000,
          enableLogging: true,
          logger: { log: vi.fn() },
        },
        logger,
      });

      (options.axiosInstance.get as Mock).mockResolvedValue({
        data: {
          fileId: 'file_123.enc',
          downloadUrl: 'https://blob.storage.com/files/file_123',
          expiresAt: '2025-12-31T23:59:59Z',
        },
      });

      const successData = new Uint8Array([1, 2, 3, 4, 5]);
      (options.blobClient.get as Mock)
        .mockRejectedValueOnce({
          response: {
            status: 503,
            data: {},
          },
        })
        .mockResolvedValueOnce({ data: successData.buffer });

      const service = new DownloadService(options);
      const resultPromise = service.downloadEncryptedFile(CAPSA_ID, 'file_123.enc');

      await vi.runAllTimersAsync();
      await resultPromise;

      const logCalls = (logger.log as Mock).mock.calls.map((call) => call[0] as string);
      expect(logCalls).toEqual([expect.stringMatching(/^\[Capsara SDK\] Retry 1\/\d+ for 503 - waiting \d+ms$/)]);
    });

    it('should use server-suggested retry delay', async () => {
      const options = createDefaultOptions();

      (options.axiosInstance.get as Mock).mockResolvedValue({
        data: {
          fileId: 'file_123.enc',
          downloadUrl: 'https://blob.storage.com/files/file_123',
          expiresAt: '2025-12-31T23:59:59Z',
        },
      });

      const successData = new Uint8Array([1, 2, 3, 4, 5]);
      (options.blobClient.get as Mock)
        .mockRejectedValueOnce({
          response: {
            status: 503,
            data: { error: { retryAfter: 5 } }, // 5 seconds
          },
        })
        .mockResolvedValueOnce({ data: successData.buffer });
      // The backoff this must NOT use would be 1000 to 1300 ms; jitter is pinned so it cannot be 5000
      vi.spyOn(Math, 'random').mockReturnValue(0);

      const service = new DownloadService(options);
      const resultPromise = service.downloadEncryptedFile(CAPSA_ID, 'file_123.enc');

      // Exactly the 5000 ms the server asked for: not retried one millisecond earlier
      await vi.advanceTimersByTimeAsync(4_999);
      expect(options.blobClient.get).toHaveBeenCalledTimes(1);
      await vi.advanceTimersByTimeAsync(1);
      await expect(resultPromise).resolves.toEqual(Buffer.from(successData));

      expect(options.blobClient.get).toHaveBeenCalledTimes(2);
    });

    it('should honour a Retry-After header of 7 seconds exactly', async () => {
      const options = createDefaultOptions();
      (options.axiosInstance.get as Mock).mockResolvedValue({
        data: { fileId: 'file_123.enc', downloadUrl: 'https://blob.storage.com/files/file_123', expiresAt: '2025-12-31T23:59:59Z' },
      });
      (options.blobClient.get as Mock)
        .mockRejectedValueOnce({ response: { status: 429, data: '', headers: { 'retry-after': '7' } } })
        .mockResolvedValueOnce({ data: new Uint8Array([9]).buffer });
      vi.spyOn(Math, 'random').mockReturnValue(0);

      const resultPromise = new DownloadService(options).downloadEncryptedFile(CAPSA_ID, 'file_123.enc');

      await vi.advanceTimersByTimeAsync(6_999);
      expect(options.blobClient.get).toHaveBeenCalledTimes(1);
      await vi.advanceTimersByTimeAsync(1);
      await expect(resultPromise).resolves.toEqual(Buffer.from([9]));
      expect(options.blobClient.get).toHaveBeenCalledTimes(2);
    });

    it('should cap retry delay at maxDelay', async () => {
      const options = createDefaultOptions({
        retryConfig: {
          maxRetries: 3,
          baseDelay: 50000, // Very high base
          maxDelay: 1000, // Low cap
          enableLogging: false,
          logger: { log: vi.fn() },
        },
      });

      (options.axiosInstance.get as Mock).mockResolvedValue({
        data: {
          fileId: 'file_123.enc',
          downloadUrl: 'https://blob.storage.com/files/file_123',
          expiresAt: '2025-12-31T23:59:59Z',
        },
      });

      const successData = new Uint8Array([1, 2, 3, 4, 5]);
      (options.blobClient.get as Mock)
        .mockRejectedValueOnce({
          response: {
            status: 503,
            data: {},
          },
        })
        .mockResolvedValueOnce({ data: successData.buffer });
      // Uncapped, the first backoff would be 50000 ms plus 15 percent jitter
      vi.spyOn(Math, 'random').mockReturnValue(0.5);

      const service = new DownloadService(options);
      const resultPromise = service.downloadEncryptedFile(CAPSA_ID, 'file_123.enc');

      // The wait is maxDelay, 1000 ms: no shorter and no longer
      await vi.advanceTimersByTimeAsync(999);
      expect(options.blobClient.get).toHaveBeenCalledTimes(1);
      await vi.advanceTimersByTimeAsync(1);
      await expect(resultPromise).resolves.toEqual(Buffer.from(successData));

      expect(options.blobClient.get).toHaveBeenCalledTimes(2);
    });

    it('should use exponential backoff when no server delay', async () => {
      const options = createDefaultOptions();

      (options.axiosInstance.get as Mock).mockResolvedValue({
        data: {
          fileId: 'file_123.enc',
          downloadUrl: 'https://blob.storage.com/files/file_123',
          expiresAt: '2025-12-31T23:59:59Z',
        },
      });

      const successData = new Uint8Array([1, 2, 3, 4, 5]);
      (options.blobClient.get as Mock)
        .mockRejectedValueOnce({
          response: {
            status: 503,
            data: {}, // No retryAfter
          },
        })
        .mockRejectedValueOnce(Object.assign(new Error('socket hang up'), { code: 'ECONNRESET' }))
        .mockResolvedValueOnce({ data: successData.buffer });
      // Jitter is random() * 30 percent of the backoff: 0.5 makes it exactly 15 percent
      vi.spyOn(Math, 'random').mockReturnValue(0.5);

      const service = new DownloadService(options);
      const resultPromise = service.downloadEncryptedFile(CAPSA_ID, 'file_123.enc');

      // First retry: baseDelay 1000 ms * 2^0 + 150 ms jitter = 1150 ms
      await vi.advanceTimersByTimeAsync(1_149);
      expect(options.blobClient.get).toHaveBeenCalledTimes(1);
      await vi.advanceTimersByTimeAsync(1);
      expect(options.blobClient.get).toHaveBeenCalledTimes(2);

      // Second retry, after a dropped connection: 1000 ms * 2^1 + 300 ms jitter = 2300 ms
      await vi.advanceTimersByTimeAsync(2_299);
      expect(options.blobClient.get).toHaveBeenCalledTimes(2);
      await vi.advanceTimersByTimeAsync(1);
      await expect(resultPromise).resolves.toEqual(Buffer.from(successData));

      expect(options.blobClient.get).toHaveBeenCalledTimes(3);
    });

    function withDownloadUrl(options: DownloadServiceOptions): void {
      (options.axiosInstance.get as Mock).mockResolvedValue({
        data: { fileId: 'file_123.enc', downloadUrl: 'https://blob.storage.com/files/file_123', expiresAt: '2025-12-31T23:59:59Z' },
      });
    }

    it('should retry a dropped blob connection', async () => {
      const options = createDefaultOptions();
      withDownloadUrl(options);
      (options.blobClient.get as Mock)
        .mockRejectedValueOnce(Object.assign(new Error('socket hang up'), { code: 'ECONNRESET' }))
        .mockResolvedValueOnce({ data: new Uint8Array([1]).buffer });

      const resultPromise = new DownloadService(options).downloadEncryptedFile(CAPSA_ID, 'file_123.enc');
      await vi.runAllTimersAsync();

      await expect(resultPromise).resolves.toEqual(Buffer.from([1]));
      expect(options.blobClient.get).toHaveBeenCalledTimes(2);
    });

    it('should retry a blob download timeout (GET)', async () => {
      const options = createDefaultOptions();
      withDownloadUrl(options);
      (options.blobClient.get as Mock)
        .mockRejectedValueOnce(Object.assign(new Error('timeout of 60000ms exceeded'), { code: 'ECONNABORTED' }))
        .mockResolvedValueOnce({ data: new Uint8Array([2]).buffer });

      const resultPromise = new DownloadService(options).downloadEncryptedFile(CAPSA_ID, 'file_123.enc');
      await vi.runAllTimersAsync();

      await expect(resultPromise).resolves.toEqual(Buffer.from([2]));
    });

    it('should honour a Retry-After header capped at maxDelay', async () => {
      const options = createDefaultOptions();
      withDownloadUrl(options);
      (options.blobClient.get as Mock)
        .mockRejectedValueOnce({ response: { status: 503, data: '', headers: { 'retry-after': '90' } } })
        .mockResolvedValueOnce({ data: new Uint8Array([3]).buffer });

      const resultPromise = new DownloadService(options).downloadEncryptedFile(CAPSA_ID, 'file_123.enc');
      await vi.advanceTimersByTimeAsync(29_999);
      expect(options.blobClient.get).toHaveBeenCalledTimes(1);
      await vi.advanceTimersByTimeAsync(1);
      await expect(resultPromise).resolves.toEqual(Buffer.from([3]));
      expect(options.blobClient.get).toHaveBeenCalledTimes(2);
    });

    it('should not retry a cancelled blob download', async () => {
      const options = createDefaultOptions();
      withDownloadUrl(options);
      const cancelled = Object.assign(new Error('canceled'), { code: 'ERR_CANCELED' });
      (options.blobClient.get as Mock).mockRejectedValue(cancelled);

      const thrown = await new DownloadService(options).downloadEncryptedFile(CAPSA_ID, 'file_123.enc').catch((e: unknown) => e);
      expect(thrown).toBeInstanceOf(CapsaraCapsaError);
      expect(thrown).toMatchObject({ code: 'DOWNLOAD_FAILED', statusCode: 0 });
      expect((thrown as CapsaraCapsaError).cause).toBe(cancelled);
      expect(options.blobClient.get).toHaveBeenCalledTimes(1);
    });
  });
});
