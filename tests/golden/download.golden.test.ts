/// <reference types="vitest/globals" />
/**
 * Golden Unit Tests - Download Operations
 * Tests the signed hash check before decryption, missing authTag error,
 * blob retry 503/429, max retries, SAS URL expiration, error context.
 */

import { DownloadService, type DownloadServiceOptions, type FileMetadata } from '../../src/internal/services/download-service.js';
import type { AxiosInstance } from 'axios';
import type { AxiosLikeError } from '../../src/errors/capsara-error.js';
import { CapsaraCapsaError } from '../../src/errors/capsa-error.js';
import { computeHash, encryptAES, encryptAESRaw, generateMasterKey } from '../../src/internal/crypto/primitives.js';
import { SUITE_MESSAGES } from '../../src/internal/crypto/suite.js';

function createMockAxios(): AxiosInstance {
  return {
    get: vi.fn(),
    post: vi.fn(),
    interceptors: {
      request: { use: vi.fn() },
      response: { use: vi.fn() },
    },
  } as unknown as AxiosInstance;
}

function createService(overrides?: {
  httpGet?: ReturnType<typeof vi.fn>;
  blobGet?: ReturnType<typeof vi.fn>;
}): {
  service: DownloadService;
  http: AxiosInstance;
  blob: AxiosInstance;
} {
  const http = createMockAxios();
  const blob = createMockAxios();

  if (overrides?.httpGet) (http.get as ReturnType<typeof vi.fn>) = overrides.httpGet;
  if (overrides?.blobGet) (blob.get as ReturnType<typeof vi.fn>) = overrides.blobGet;

  const options: DownloadServiceOptions = {
    axiosInstance: http,
    blobClient: blob,
    retryConfig: {
      maxRetries: 3,
      baseDelay: 100,
      maxDelay: 5000,
      enableLogging: false,
      logger: { log: vi.fn() },
    },
    logger: { log: vi.fn() },
  };

  const service = new DownloadService(options);
  return { service, http, blob };
}

/** One file encrypted under a fresh master key, with the metadata a verified capsa holds for it. */
function encryptedFile(content: string, filename = 'report.txt'): { masterKey: Buffer; blob: Buffer; metadata: FileMetadata } {
  const masterKey = generateMasterKey();
  const encrypted = encryptAESRaw(Buffer.from(content, 'utf-8'), masterKey);
  const name = encryptAES(Buffer.from(filename, 'utf-8'), masterKey);
  return {
    masterKey,
    blob: encrypted.encryptedData,
    metadata: {
      hash: computeHash(encrypted.encryptedData),
      size: encrypted.encryptedData.length,
      iv: encrypted.iv.toString('base64url'),
      authTag: encrypted.authTag.toString('base64url'),
      encryptedFilename: name.encryptedData,
      filenameIV: name.iv,
      filenameAuthTag: name.authTag,
    },
  };
}

/** Makes the download URL request succeed and blob storage return `blob`. */
function serve(http: AxiosInstance, blob: AxiosInstance, bytes: Buffer): void {
  (http.get as ReturnType<typeof vi.fn>).mockResolvedValueOnce({
    data: {
      fileId: 'file_1.enc',
      downloadUrl: 'https://blob.example.com/f?sas=tok',
      expiresAt: '2025-12-31T23:59:59Z',
    },
  });
  (blob.get as ReturnType<typeof vi.fn>).mockResolvedValueOnce({ data: new Uint8Array(bytes).buffer });
}

describe('Golden: Download', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('should get download URL from API', async () => {
    const { service, http } = createService();
    (http.get as ReturnType<typeof vi.fn>).mockResolvedValueOnce({
      data: {
        fileId: 'file_1.enc',
        downloadUrl: 'https://blob.example.com/file_1.enc?sas=token',
        expiresAt: '2025-12-31T23:59:59Z',
      },
    });

    const result = await service.getFileDownloadUrl('capsa_AAAAAAAAAAAAAAAAAAAAAA', 'file_1.enc');

    expect(result.downloadUrl).toContain('sas=token');
    expect(result.expiresAt).toBe('2025-12-31T23:59:59Z');
  });

  it('should download encrypted file from blob storage via SAS URL', async () => {
    const { service, http, blob } = createService();
    (http.get as ReturnType<typeof vi.fn>).mockResolvedValueOnce({
      data: {
        fileId: 'file_1.enc',
        downloadUrl: 'https://blob.example.com/file_1.enc?sas=tok',
        expiresAt: '2025-12-31T23:59:59Z',
      },
    });
    const fileBuffer = Buffer.from('encrypted-content');
    (blob.get as ReturnType<typeof vi.fn>).mockResolvedValueOnce({
      data: fileBuffer.buffer.slice(fileBuffer.byteOffset, fileBuffer.byteOffset + fileBuffer.byteLength),
    });

    const result = await service.downloadEncryptedFile('capsa_AAAAAAAAAAAAAAAAAAAAAA', 'file_1.enc');

    expect(Buffer.isBuffer(result)).toBe(true);
  });

  it('should download, check the signed hash and decrypt a file', async () => {
    const { service, http, blob } = createService();
    const file = encryptedFile('file content', 'notes.txt');
    serve(http, blob, file.blob);

    const result = await service.downloadAndDecryptFile('capsa_AAAAAAAAAAAAAAAAAAAAAA', 'file_1.enc', file.masterKey, file.metadata);

    expect(result.data.toString('utf-8')).toBe('file content');
    expect(result.filename).toBe('notes.txt');
    expect(result.safeFilename).toBe('notes.txt');
  });

  it('should refuse a download that is not the signed blob with FILE_HASH_MISMATCH', async () => {
    const { service, http, blob } = createService();
    const file = encryptedFile('file content');
    const changed = Buffer.from(file.blob);
    changed[0] = changed[0]! ^ 0x01;
    serve(http, blob, changed);

    const error = await service
      .downloadAndDecryptFile('capsa_AAAAAAAAAAAAAAAAAAAAAA', 'file_1.enc', file.masterKey, file.metadata)
      .catch((e: unknown) => e);

    expect(error).toBeInstanceOf(CapsaraCapsaError);
    expect(error).toMatchObject({
      code: 'FILE_HASH_MISMATCH',
      statusCode: 0,
      message: SUITE_MESSAGES.FILE_HASH_MISMATCH,
      details: { capsaId: 'capsa_AAAAAAAAAAAAAAAAAAAAAA', fileId: 'file_1.enc' },
    });
  });

  it('should throw security error when authTag is missing', async () => {
    // The blob is the signed one, but without a 16-byte authTag nothing is decrypted
    const { service, http, blob } = createService();
    const file = encryptedFile('file content');
    serve(http, blob, file.blob);

    const metadataNoAuth = { ...file.metadata, authTag: '' };

    await expect(
      service.downloadAndDecryptFile('capsa_AAAAAAAAAAAAAAAAAAAAAA', 'file_1.enc', file.masterKey, metadataNoAuth)
    ).rejects.toMatchObject({ code: 'DOWNLOAD_FAILED', statusCode: 0, message: SUITE_MESSAGES.DOWNLOAD_FAILED });
  });

  it('should retry blob download on 503 status', async () => {
    vi.useFakeTimers();
    const { service, http, blob } = createService();
    (http.get as ReturnType<typeof vi.fn>).mockResolvedValue({
      data: {
        fileId: 'file_1.enc',
        downloadUrl: 'https://blob.example.com/f?sas=tok',
        expiresAt: '2025-12-31T23:59:59Z',
      },
    });

    // First call: 503, second call: success
    const error503 = new Error('Service Unavailable') as AxiosLikeError;
    error503.response = {
      status: 503,
      data: { error: { retryAfter: 0.01 } },
    };

    const fileBuffer = Buffer.from('content');
    (blob.get as ReturnType<typeof vi.fn>)
      .mockRejectedValueOnce(error503)
      .mockResolvedValueOnce({
        data: fileBuffer.buffer.slice(fileBuffer.byteOffset, fileBuffer.byteOffset + fileBuffer.byteLength),
      });

    const pending = service.downloadEncryptedFile('capsa_AAAAAAAAAAAAAAAAAAAAAA', 'file_1.enc');
    await vi.runAllTimersAsync();
    const result = await pending;

    expect(Buffer.isBuffer(result)).toBe(true);
    expect(blob.get).toHaveBeenCalledTimes(2);
  });

  it('should retry blob download on 429 status', async () => {
    vi.useFakeTimers();
    const { service, http, blob } = createService();
    (http.get as ReturnType<typeof vi.fn>).mockResolvedValue({
      data: {
        fileId: 'file_1.enc',
        downloadUrl: 'https://blob.example.com/f?sas=tok',
        expiresAt: '2025-12-31T23:59:59Z',
      },
    });

    const error429 = new Error('Too Many Requests') as AxiosLikeError;
    error429.response = {
      status: 429,
      data: { error: { retryAfter: 0.01 } },
    };

    const fileBuffer = Buffer.from('content');
    (blob.get as ReturnType<typeof vi.fn>)
      .mockRejectedValueOnce(error429)
      .mockResolvedValueOnce({
        data: fileBuffer.buffer.slice(fileBuffer.byteOffset, fileBuffer.byteOffset + fileBuffer.byteLength),
      });

    const pending = service.downloadEncryptedFile('capsa_AAAAAAAAAAAAAAAAAAAAAA', 'file_1.enc');
    await vi.runAllTimersAsync();
    const result = await pending;
    expect(Buffer.isBuffer(result)).toBe(true);
  });

  it('should stop retrying after max retries exceeded', async () => {
    vi.useFakeTimers();
    const { service, http, blob } = createService();
    (http.get as ReturnType<typeof vi.fn>).mockResolvedValue({
      data: {
        fileId: 'file_1.enc',
        downloadUrl: 'https://blob.example.com/f?sas=tok',
        expiresAt: '2025-12-31T23:59:59Z',
      },
    });

    const error503 = new Error('Service Unavailable') as AxiosLikeError;
    error503.response = {
      status: 503,
      data: { error: { retryAfter: 0.001 } },
    };

    // Fail all attempts (initial + 3 retries = 4 calls)
    (blob.get as ReturnType<typeof vi.fn>).mockRejectedValue(error503);

    const failure = service.downloadEncryptedFile('capsa_AAAAAAAAAAAAAAAAAAAAAA', 'file_1.enc').catch((e: unknown) => e);
    await vi.runAllTimersAsync();
    const thrown = await failure;

    expect(thrown).toBeInstanceOf(CapsaraCapsaError);
    expect(thrown).toMatchObject({ code: 'DOWNLOAD_FAILED', statusCode: 0 });
    expect((thrown as CapsaraCapsaError).cause).toBe(error503);

    // 1 initial + 3 retries = 4 total
    expect(blob.get).toHaveBeenCalledTimes(4);
  });

  it('should give every download failure the capsaId and fileId as context', async () => {
    const file = encryptedFile('file content');
    const context = { capsaId: 'capsa_BBBBBBBBBBBBBBBBBBBBBB', fileId: 'file_abc.enc' };

    // The signed blob under the wrong master key: DOWNLOAD_FAILED
    const wrongKey = createService();
    serve(wrongKey.http, wrongKey.blob, file.blob);
    await expect(
      wrongKey.service.downloadAndDecryptFile('capsa_BBBBBBBBBBBBBBBBBBBBBB', 'file_abc.enc', generateMasterKey(), file.metadata)
    ).rejects.toMatchObject({ code: 'DOWNLOAD_FAILED', statusCode: 0, details: context });

    // Bytes that are not the signed blob: FILE_HASH_MISMATCH
    const otherBytes = createService();
    serve(otherBytes.http, otherBytes.blob, Buffer.from('encrypted'));
    await expect(
      otherBytes.service.downloadAndDecryptFile('capsa_BBBBBBBBBBBBBBBBBBBBBB', 'file_abc.enc', file.masterKey, file.metadata)
    ).rejects.toMatchObject({ code: 'FILE_HASH_MISMATCH', statusCode: 0, details: context });

    // Blob storage refusing the download: DOWNLOAD_FAILED, with the IDs in the message too
    const refused = createService();
    (refused.http.get as ReturnType<typeof vi.fn>).mockResolvedValueOnce({
      data: { fileId: 'file_abc.enc', downloadUrl: 'https://blob.example.com/f?sas=tok', expiresAt: '2025-12-31T23:59:59Z' },
    });
    (refused.blob.get as ReturnType<typeof vi.fn>).mockRejectedValueOnce(
      Object.assign(new Error('Request failed with status code 403'), { response: { status: 403, data: 'AuthenticationFailed' } })
    );
    const error = await refused.service
      .downloadAndDecryptFile('capsa_BBBBBBBBBBBBBBBBBBBBBB', 'file_abc.enc', file.masterKey, file.metadata)
      .catch((e: unknown) => e);
    expect(error).toMatchObject({ code: 'DOWNLOAD_FAILED', statusCode: 0, details: context });
    expect((error as Error).message).toContain('capsa_BBBBBBBBBBBBBBBBBBBBBB');
    expect((error as Error).message).toContain('file_abc.enc');
  });
});
