/** File download and decryption service. */

import type { AxiosInstance } from 'axios';
import { decryptFileBlob, decryptFilename, type VerifiedFileMetadata } from '../decryptor/capsa-decryptor.js';
import { sanitizeFilename } from '../utils/safe-filename.js';
import { assertCapsaId, assertFileId } from '../utils/capsa-id.js';
import { assertOnBehalfOf, onBehalfOfQuery } from '../utils/on-behalf-of.js';
import type { OnBehalfOf } from '../../types/index.js';
import { CapsaraCapsaError } from '../../errors/capsa-error.js';
import { SUITE_MESSAGES } from '../crypto/suite.js';
import type { AxiosLikeError } from '../../errors/capsara-error.js';
import {
  classifyFailure,
  computeRetryDelay,
  describeFailure,
  formatRetryMessage,
  getServerSuggestedDelay,
  isRetryableFailure,
  sleep,
  type RetryConfig,
  type RetryLogger,
} from '../config/retry-interceptor.js';

export interface DownloadServiceOptions {
  axiosInstance: AxiosInstance;
  blobClient: AxiosInstance;
  retryConfig: Required<RetryConfig>;
  logger: RetryLogger;
  /** The largest decompressed file this client accepts, in bytes. Default: 1 GiB. */
  maxDecompressedSize?: number;
}

/** A file's metadata from a verified capsa. */
export type FileMetadata = VerifiedFileMetadata;

export interface DecryptedFileResult {
  /** Decrypted file contents. */
  data: Buffer;
  /**
   * The file name exactly as the sender supplied it. It is untrusted and can
   * hold path separators or other unsafe characters; do not use it as a path.
   */
  filename: string;
  /**
   * The file name made safe to write to disk: a single path segment with no
   * separators, control characters, Windows-invalid characters or reserved
   * device names, at most 255 UTF-8 bytes. Join it to a directory you chose.
   * See sanitizeFilename for the rules.
   */
  readonly safeFilename: string;
}

/** A response body longer than the limit it was read under. Raised by this module's own count. */
class BodyTooLongError extends Error {
  constructor(limit: number) {
    super(`The response body is longer than ${limit} bytes`);
    this.name = 'BodyTooLongError';
  }
}

interface ReadableBody extends AsyncIterable<unknown> {
  destroy?: (error?: Error) => void;
  setTimeout?: (ms: number, callback: () => void) => unknown;
}

function isReadableBody(body: unknown): body is ReadableBody {
  return typeof body === 'object' && body !== null && !(body instanceof Uint8Array) && Symbol.asyncIterator in body;
}

/**
 * Reads a response body, counting the bytes as they arrive. The moment the count passes
 * `maxLength` the transfer is abandoned with BodyTooLongError: nothing longer is ever buffered,
 * and the limit does not depend on how the HTTP library words or codes its own errors.
 * @param idleTimeoutMs - Abandons a stream on which nothing arrives for this long
 */
async function readBody(body: unknown, maxLength: number | undefined, idleTimeoutMs: number | undefined): Promise<Buffer> {
  if (isReadableBody(body)) {
    if (idleTimeoutMs !== undefined && idleTimeoutMs > 0 && typeof body.setTimeout === 'function') {
      body.setTimeout(idleTimeoutMs, () => {
        body.destroy?.(Object.assign(new Error('The download stalled'), { code: 'ETIMEDOUT' }));
      });
    }
    const chunks: Buffer[] = [];
    let received = 0;
    try {
      for await (const chunk of body) {
        const bytes = typeof chunk === 'string' ? Buffer.from(chunk) : Buffer.from(chunk as Uint8Array);
        received += bytes.length;
        if (maxLength !== undefined && received > maxLength) {
          throw new BodyTooLongError(maxLength);
        }
        chunks.push(bytes);
      }
    } catch (error) {
      body.destroy?.();
      throw error;
    }
    return Buffer.concat(chunks, received);
  }
  // A transport that hands the body over whole
  let bytes: Buffer;
  if (body instanceof Uint8Array) {
    bytes = Buffer.from(body.buffer, body.byteOffset, body.byteLength);
  } else if (body instanceof ArrayBuffer) {
    bytes = Buffer.from(body);
  } else {
    throw new Error('The download response has no body');
  }
  if (maxLength !== undefined && bytes.length > maxLength) {
    throw new BodyTooLongError(maxLength);
  }
  return bytes;
}

/** Maximum download URL lifetime in minutes (server-enforced). */
const MAX_DOWNLOAD_URL_EXPIRES_MINUTES = 60;

export class DownloadService {
  private http: AxiosInstance;
  private blobDownloadClient: AxiosInstance;
  private retryConfig: Required<RetryConfig>;
  private logger: RetryLogger;
  private maxDecompressedSize: number | undefined;

  constructor(options: DownloadServiceOptions) {
    this.maxDecompressedSize = options.maxDecompressedSize;
    this.http = options.axiosInstance;
    this.blobDownloadClient = options.blobClient;
    this.retryConfig = options.retryConfig;
    this.logger = options.logger;
  }

  /**
   * Get a temporary download URL for an encrypted file.
   *
   * @param expiresInMinutes - URL lifetime in minutes (default: 60). Clamped to the range 1-60;
   *   the maximum of 60 minutes is enforced by the server.
   * @param onBehalfOf - For a delegate: whom this download is for
   */
  async getFileDownloadUrl(
    capsaId: string,
    fileId: string,
    expiresInMinutes = 60,
    onBehalfOf?: OnBehalfOf
  ): Promise<{ downloadUrl: string; expiresAt: string }> {
    // Both IDs are checked before any other argument and before any request
    assertCapsaId(capsaId);
    assertFileId(fileId);
    assertOnBehalfOf(onBehalfOf);
    const expires = Math.min(Math.max(Math.trunc(expiresInMinutes), 1), MAX_DOWNLOAD_URL_EXPIRES_MINUTES);
    let data: unknown;
    try {
      const response = await this.http.get<unknown>(`/api/capsas/${capsaId}/files/${fileId}/download${onBehalfOfQuery(onBehalfOf)}`, {
        params: { expires },
      });
      data = response.data;
    } catch (error) {
      throw CapsaraCapsaError.fromApiError(error);
    }
    // The body must be an object that carries the URL: without one there is nothing to fetch
    const stated = typeof data === 'object' && data !== null && !Array.isArray(data) ? (data as { downloadUrl?: unknown }).downloadUrl : undefined;
    if (typeof stated !== 'string' || stated.length === 0) {
      throw new CapsaraCapsaError(
        `The server returned an unexpected download response body for file ${fileId} in capsa ${capsaId}.`,
        'INVALID_RESPONSE',
        0,
        { capsaId, fileId }
      );
    }
    const { downloadUrl, expiresAt } = data as { downloadUrl: string; expiresAt: string };
    return { downloadUrl, expiresAt };
  }

  /**
   * Download the encrypted bytes of a file, without decrypting them.
   * @throws CapsaraCapsaError DOWNLOAD_FAILED when the bytes cannot be fetched, with the
   *   transport's own error kept as the cause, as downloadAndDecryptFile reports it
   */
  async downloadEncryptedFile(capsaId: string, fileId: string, onBehalfOf?: OnBehalfOf): Promise<Buffer> {
    const { downloadUrl } = await this.getFileDownloadUrl(capsaId, fileId, 60, onBehalfOf);
    try {
      return await this.downloadFileWithRetry(downloadUrl, 0);
    } catch (error) {
      throw CapsaraCapsaError.downloadFailed(capsaId, fileId, error);
    }
  }

  /**
   * Download and decrypt one file of a verified capsa. `metadata` is the
   * file's entry from the verified capsa. The complete download is hashed and matched against
   * the signed hash before a byte is decrypted.
   * @throws CapsaraCapsaError FILE_HASH_MISMATCH when the bytes are not the signed ones;
   *   DOWNLOAD_FAILED when the file cannot be fetched, decrypted or decompressed
   */
  async downloadAndDecryptFile(
    capsaId: string,
    fileId: string,
    masterKey: Buffer,
    metadata: FileMetadata,
    onBehalfOf?: OnBehalfOf
  ): Promise<DecryptedFileResult> {
    const { downloadUrl } = await this.getFileDownloadUrl(capsaId, fileId, 60, onBehalfOf);
    let encryptedData: Buffer;
    try {
      // The transfer is bounded by the file's signed size: nothing longer is ever buffered
      encryptedData = await this.downloadFileWithRetry(downloadUrl, 0, metadata.size);
    } catch (error) {
      if (error instanceof BodyTooLongError) {
        // More bytes than the signed size cannot be the signed blob: refused before hashing
        throw new CapsaraCapsaError(SUITE_MESSAGES.FILE_HASH_MISMATCH, 'FILE_HASH_MISMATCH', 0, { capsaId, fileId });
      }
      throw CapsaraCapsaError.downloadFailed(capsaId, fileId, error);
    }
    // Size and hash are checked, then the file is decrypted: nothing is decrypted until the whole blob matches its signed hash
    const data = await decryptFileBlob(masterKey, metadata, encryptedData, {
      capsaId,
      fileId,
      maxDecompressedSize: this.maxDecompressedSize,
    });
    let filename: string;
    try {
      filename = decryptFilename(
        metadata.encryptedFilename,
        masterKey,
        metadata.filenameIV,
        metadata.filenameAuthTag
      );
    } catch (error) {
      throw CapsaraCapsaError.downloadFailed(capsaId, fileId, error);
    }
    return { data, filename, safeFilename: sanitizeFilename(filename) };
  }

  /**
   * @param maxLength - The largest body accepted, in bytes; the transfer is abandoned as soon as
   *   more arrives. Omitted: the blob client's own limit applies.
   */
  private async downloadFileWithRetry(downloadUrl: string, retryCount: number, maxLength?: number): Promise<Buffer> {
    const defaults = this.blobDownloadClient.defaults as { maxContentLength?: number; timeout?: number } | undefined;
    const clientLimit = typeof defaults?.maxContentLength === 'number' && defaults.maxContentLength >= 0 ? defaults.maxContentLength : undefined;
    try {
      // The body is streamed and counted here, so the limit is this code's own
      const response = await this.blobDownloadClient.get<unknown>(downloadUrl, { responseType: 'stream' });
      return await readBody(response.data, maxLength ?? clientLimit, defaults?.timeout);
    } catch (error) {
      if (!isRetryableFailure(classifyFailure(error), 'get') || retryCount >= this.retryConfig.maxRetries) {
        throw error;
      }

      const response = (error as AxiosLikeError).response;
      const serverDelay = response ? getServerSuggestedDelay(response.data, response.headers) : null;
      const { delay } = computeRetryDelay(retryCount, serverDelay, this.retryConfig);

      if (this.retryConfig.enableLogging) {
        this.logger.log(formatRetryMessage(retryCount + 1, this.retryConfig.maxRetries, describeFailure(error), delay));
      }

      await sleep(delay);
      return this.downloadFileWithRetry(downloadUrl, retryCount + 1, maxLength);
    }
  }
}
