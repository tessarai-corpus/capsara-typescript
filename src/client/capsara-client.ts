/** Primary interface for zero-knowledge encrypted file sharing. */

import axios, { type AxiosInstance } from 'axios';
import { AuthService } from '../internal/services/auth-service.js';
import { KeyManager } from '../internal/services/key-service.js';
import { LimitsManager } from '../internal/services/limits-service.js';
import {
  AccountClient,
  type PublicKeyInfo,
  type KeyHistoryEntry,
  type RotateKeyOptions,
} from '../internal/services/account-service.js';
import { CapsaService } from '../internal/services/capsa-service.js';
import { DownloadService, type DecryptedFileResult } from '../internal/services/download-service.js';
import { UploadService, type SendResult } from '../internal/services/upload-service.js';
import { AuditService } from '../internal/services/audit-service.js';
import { DecryptedCapsaCache } from '../internal/capsa-cache.js';
import {
  generateKeyBundle,
  loadPrivateKeyBundle,
  zeroPrivateKeyBundle,
  type GeneratedKeyBundle,
  type LoadedPrivateKeyBundle,
} from '../internal/crypto/key-generator.js';
import { SuiteError } from '../internal/crypto/suite.js';
import { CapsaBuilder } from '../builder/capsa-builder.js';
import { DEFAULT_MAX_DECOMPRESSED_SIZE, type DecryptedCapsa } from '../internal/decryptor/capsa-decryptor.js';
import {
  createAxiosConfig,
  configureRetryInterceptor,
  createHttpAgent,
  createHttpsAgent,
  DEFAULT_TIMEOUT_CONFIG,
  type HttpTimeoutConfig,
} from '../internal/config/http-client.js';
import type { RetryConfig, RetryLogger } from '../internal/config/retry-interceptor.js';
import { addTokenRefreshInterceptor, createTokenRefresher, type TokenRefresher } from '../internal/config/token-refresh.js';
import type {
  AuthCredentials,
  AuthResponse,
  Capsa,
  PublicKeyBundle,
  SystemLimits,
  CapsaListFilters,
  CapsaListResponse,
  OnBehalfOf,
  GetAuditEntriesFilters,
  GetAuditEntriesResponse,
  CreateAuditEntryRequest,
  CreateAuditEntryResponse,
} from '../types/index.js';
import { CapsaraError } from '../errors/capsara-error.js';
import { CapsaraCapsaError } from '../errors/capsa-error.js';
import { assertCapsaId, assertFileId } from '../internal/utils/capsa-id.js';
import { assertOnBehalfOf, onBehalfOfKey } from '../internal/utils/on-behalf-of.js';
import { createLogger, type SdkLogger } from '../internal/logging.js';
import { assertValidUserAgentSuffix } from '../internal/version.js';

function notLoggedIn(): CapsaraError {
  return new CapsaraError('Creator identity not set. Call login() first.', 'NOT_LOGGED_IN', 0);
}

function missingPrivateKey(): CapsaraError {
  return new CapsaraError('Private key required. Call setPrivateKey() first.', 'MISSING_PRIVATE_KEY', 0);
}

/**
 * A private key bundle is validated when it is given to the client, so a client never holds an
 * invalid one when a capsa arrives: `INVALID_PRIVATE_KEY` at that moment.
 */
function loadUsablePrivateKey(privateKey: string): LoadedPrivateKeyBundle {
  try {
    return loadPrivateKeyBundle(privateKey);
  } catch (error) {
    if (error instanceof SuiteError) {
      throw new CapsaraError(error.message, error.code, 0);
    }
    throw error;
  }
}

export interface CapsaraClientOptions {
  accessToken?: string;
  expectedIssuer?: string;
  expectedAudience?: string;
  timeout?: Partial<HttpTimeoutConfig>;
  retry?: RetryConfig;
  maxBatchSize?: number;
  cacheTTL?: number;
  /** Earlier private key bundles (their text), for capsas wrapped to a key bundle since rotated. */
  previousPrivateKeys?: string[];
  /**
   * The largest decompressed file this client accepts, in bytes. A compressed file whose signed
   * original size is larger fails with `DOWNLOAD_FAILED` before anything is decompressed.
   * Default: 1073741824 (1 GiB). Raise it knowingly if your application handles larger files.
   */
  maxDecompressedSize?: number;
  /**
   * Custom user agent string to append to the default SDK user agent.
   * Default: "Capsara-SDK-typescript/<sdk version> (Node.js <node version>; <platform>)"
   * If provided, becomes: "Capsara-SDK-typescript/<sdk version> (Node.js <node version>; <platform>) YourCustomAgent"
   * A value containing CR or LF is refused at construction with `VALIDATION_ERROR`.
   */
  userAgent?: string;
  /**
   * Receives every message the SDK emits: token refresh failures, JWT issuer/audience mismatches
   * and the system limits fallback. Also receives retry attempts
   * (only when `retry.enableLogging` is true) unless `retry.logger` is set, which then takes them instead.
   * When no logger is set, the SDK writes nothing to stdout or stderr.
   * A logger that throws is ignored; the SDK call carries on.
   */
  logger?: (message: string) => void;
}

export class CapsaraClient {
  private creatorId: string | null = null;
  private creatorPrivateKey: LoadedPrivateKeyBundle | null = null;
  private previousPrivateKeys: LoadedPrivateKeyBundle[] = [];
  private authService: AuthService;
  private keyManager: KeyManager;
  private limitsManager: LimitsManager;
  private accountClient: AccountClient;
  private capsaService: CapsaService;
  private downloadService: DownloadService;
  private uploadService: UploadService;
  private auditService: AuditService;
  private capsaCache: DecryptedCapsaCache;
  private axiosInstance: AxiosInstance;
  private blobClient: AxiosInstance;
  private timeoutConfig: HttpTimeoutConfig;
  private retryConfig: Required<RetryConfig>;
  private maxBatchSize: number;
  private logger: RetryLogger;
  private tokenRefresher: TokenRefresher;
  private inFlightCapsaFetches: Map<string, Promise<DecryptedCapsa>> = new Map();

  constructor(baseUrl: string, options?: CapsaraClientOptions) {
    assertValidUserAgentSuffix(options?.userAgent);
    this.timeoutConfig = { ...DEFAULT_TIMEOUT_CONFIG, ...options?.timeout };
    const logger = createLogger(options);
    // The most specific logger wins: retry.logger takes retry messages; the client logger is the fallback.
    const retryLogger = options?.retry?.logger;
    const retryLog: SdkLogger = retryLogger
      ? createLogger({ logger: (message: string) => retryLogger.log(message) })
      : logger;
    this.logger = { log: retryLog };
    const retry: RetryConfig = { ...options?.retry, logger: this.logger };
    this.retryConfig = {
      maxRetries: options?.retry?.maxRetries ?? 3,
      baseDelay: options?.retry?.baseDelay ?? 1000,
      maxDelay: options?.retry?.maxDelay ?? 30000,
      enableLogging: options?.retry?.enableLogging ?? false,
      logger: this.logger,
    };
    this.maxBatchSize = options?.maxBatchSize ?? 150;

    const axiosConfig = createAxiosConfig(baseUrl, this.timeoutConfig.apiTimeout, this.timeoutConfig, options?.userAgent);
    this.axiosInstance = axios.create(axiosConfig);
    configureRetryInterceptor(this.axiosInstance, retry);

    // No auth headers — SAS URL contains credentials
    this.blobClient = axios.create({
      timeout: this.timeoutConfig.downloadTimeout,
      maxContentLength: 1024 * 1024 * 1024, // 1GB
      maxBodyLength: 1024 * 1024 * 1024,
      httpAgent: createHttpAgent(this.timeoutConfig),
      httpsAgent: createHttpsAgent(this.timeoutConfig),
    });

    this.authService = new AuthService(baseUrl, {
      expectedIssuer: options?.expectedIssuer,
      expectedAudience: options?.expectedAudience,
      timeout: options?.timeout,
      retry,
      userAgent: options?.userAgent,
      logger,
    });

    this.axiosInstance.interceptors.request.use((config) => {
      const token = this.authService.getToken();
      if (token) {
        config.headers.Authorization = `Bearer ${token}`;
      }
      return config;
    });

    this.tokenRefresher = createTokenRefresher(this.authService);
    addTokenRefreshInterceptor(this.axiosInstance, this.tokenRefresher);

    this.keyManager = new KeyManager(baseUrl, () => this.authService.getToken(), {
      timeout: options?.timeout,
      retry,
      tokenRefresher: this.tokenRefresher,
      userAgent: options?.userAgent,
    });

    this.limitsManager = new LimitsManager(baseUrl, options?.timeout, retry, options?.userAgent, logger);
    this.accountClient = new AccountClient(
      baseUrl,
      () => this.authService.getToken(),
      options?.timeout,
      retry,
      this.tokenRefresher,
      options?.userAgent
    );

    this.capsaService = new CapsaService({
      axiosInstance: this.axiosInstance,
    });

    this.downloadService = new DownloadService({
      axiosInstance: this.axiosInstance,
      blobClient: this.blobClient,
      retryConfig: this.retryConfig,
      logger: this.logger,
      maxDecompressedSize: options?.maxDecompressedSize ?? DEFAULT_MAX_DECOMPRESSED_SIZE,
    });

    this.uploadService = new UploadService({
      baseUrl,
      keyManager: this.keyManager,
      getToken: () => this.authService.getToken(),
      tokenRefresher: this.tokenRefresher,
      timeoutConfig: this.timeoutConfig,
      retryConfig: this.retryConfig,
      logger: this.logger,
      maxBatchSize: this.maxBatchSize,
      getLimits: () => this.limitsManager.getLimits(),
      userAgent: options?.userAgent,
    });

    this.auditService = new AuditService({ axiosInstance: this.axiosInstance });

    this.capsaCache = new DecryptedCapsaCache({ ttl: options?.cacheTTL ?? 5 * 60 * 1000 });

    for (const previousKey of options?.previousPrivateKeys ?? []) {
      this.addPreviousPrivateKey(previousKey);
    }

    if (options?.accessToken) {
      this.authService.setToken(options.accessToken);
    }
  }

  async login(credentials: AuthCredentials): Promise<AuthResponse> {
    const response = await this.authService.login(credentials);
    this.creatorId = response.party.id;
    return response;
  }

  async logout(): Promise<boolean> {
    this.capsaCache.clearAll();
    return this.authService.logout();
  }

  isAuthenticated(): boolean {
    return this.authService.isAuthenticated();
  }

  /**
   * Set this party's private key bundle.
   * @param privateKey - The private key bundle text, as generateKeyBundle() returns it
   * @throws CapsaraError (INVALID_PRIVATE_KEY) if it is not a valid private key bundle
   */
  setPrivateKey(privateKey: string): void {
    const loaded = loadUsablePrivateKey(privateKey);
    const replaced = this.creatorPrivateKey;
    this.creatorPrivateKey = loaded;
    // A replaced key that is not kept as a previous key is overwritten
    if (replaced && !this.previousPrivateKeys.includes(replaced)) {
      zeroPrivateKeyBundle(replaced);
    }
  }

  /**
   * Add an earlier private key bundle, kept to open capsas wrapped to a key bundle this party
   * has since rotated. A capsa is never re-wrapped, so keep every earlier bundle you still need.
   * @param privateKey - The private key bundle text
   * @throws CapsaraError (INVALID_PRIVATE_KEY) if it is not a valid private key bundle
   */
  addPreviousPrivateKey(privateKey: string): void {
    this.rememberPreviousKey(loadUsablePrivateKey(privateKey));
  }

  private rememberPreviousKey(bundle: LoadedPrivateKeyBundle): void {
    if (!this.previousPrivateKeys.some((known) => known.fingerprint === bundle.fingerprint)) {
      this.previousPrivateKeys.push(bundle);
    } else if (bundle !== this.creatorPrivateKey && !this.previousPrivateKeys.includes(bundle)) {
      // Already held: this second copy is not kept, so it is overwritten
      zeroPrivateKeyBundle(bundle);
    }
  }

  async createCapsaBuilder(): Promise<CapsaBuilder> {
    if (!this.creatorId) {
      throw notLoggedIn();
    }
    if (!this.creatorPrivateKey) {
      throw missingPrivateKey();
    }
    const limits = await this.limitsManager.getLimits();
    return new CapsaBuilder(this.creatorId, this.creatorPrivateKey, limits);
  }

  async sendCapsas(builders: CapsaBuilder[]): Promise<SendResult> {
    if (!this.creatorId) {
      throw notLoggedIn();
    }
    return this.uploadService.sendCapsas(builders, this.creatorId);
  }

  /**
   * Fetch a capsa, verify it and decrypt it.
   *
   * A delegate may say whom it opens the capsa for with `onBehalfOf`: one or more of the
   * recipients it acts for on this capsa, or 'all'. The server records the open for them, and
   * each sees it in its audit trail. Left out, the open is recorded for the delegate's only
   * recipient; a delegate of several recipients that leaves it out is seen by none of them.
   */
  async getCapsa(capsaId: string, options?: { onBehalfOf?: OnBehalfOf }): Promise<DecryptedCapsa>;
  async getCapsa(capsaId: string, options: { decrypt: false; onBehalfOf?: OnBehalfOf }): Promise<Capsa>;
  async getCapsa(capsaId: string, options: { decrypt: true; onBehalfOf?: OnBehalfOf }): Promise<DecryptedCapsa>;
  async getCapsa(capsaId: string, options?: { decrypt?: boolean; onBehalfOf?: OnBehalfOf }): Promise<DecryptedCapsa | Capsa> {
    // A malformed ID or onBehalfOf is refused before the cache, the key check and any request
    assertCapsaId(capsaId);
    assertOnBehalfOf(options?.onBehalfOf);
    if (options?.decrypt === false) {
      return options.onBehalfOf === undefined
        ? this.capsaService.getCapsa(capsaId)
        : this.capsaService.getCapsa(capsaId, options.onBehalfOf);
    }

    // Deduplicates concurrent requests for the same capsaId and onBehalfOf
    return this.getOrCreateCapsaFetch(capsaId, options?.onBehalfOf);
  }

  private getOrCreateCapsaFetch(capsaId: string, onBehalfOf?: OnBehalfOf): Promise<DecryptedCapsa> {
    const key = `${capsaId}|${onBehalfOfKey(onBehalfOf)}`;
    const existing = this.inFlightCapsaFetches.get(key);
    if (existing) {
      return existing;
    }

    // Must set in map synchronously before any await to prevent races
    const fetchPromise = this.fetchAndDecryptCapsa(capsaId, onBehalfOf).finally(() => {
      this.inFlightCapsaFetches.delete(key);
    });
    this.inFlightCapsaFetches.set(key, fetchPromise);

    return fetchPromise;
  }

  private async fetchAndDecryptCapsa(capsaId: string, onBehalfOf?: OnBehalfOf): Promise<DecryptedCapsa> {
    if (!this.creatorPrivateKey) {
      throw missingPrivateKey();
    }

    const decryptOptions = {
      ...(this.creatorId && { partyId: this.creatorId }),
      previousPrivateKeys: this.previousPrivateKeys,
    };
    const decrypted = onBehalfOf === undefined
      ? await this.capsaService.getDecryptedCapsa(capsaId, this.creatorPrivateKey, decryptOptions)
      : await this.capsaService.getDecryptedCapsa(capsaId, this.creatorPrivateKey, decryptOptions, onBehalfOf);

    // Zeroed on cache eviction
    const masterKeyBuffer = decrypted._masterKey;
    if (masterKeyBuffer) {
      this.capsaCache.set(capsaId, masterKeyBuffer, decrypted.files.map(f => ({
        fileId: f.fileId,
        iv: f.iv,
        authTag: f.authTag,
        compressed: f.compressed,
        originalSize: f.originalSize,
        size: f.size,
        hash: f.hash,
        encryptedFilename: f.encryptedFilename,
        filenameIV: f.filenameIV,
        filenameAuthTag: f.filenameAuthTag,
      })));
    }

    return decrypted;
  }

  async listCapsas(filters?: CapsaListFilters): Promise<CapsaListResponse> {
    return this.capsaService.listCapsas(filters);
  }

  async deleteCapsa(capsaId: string): Promise<void> {
    assertCapsaId(capsaId);
    this.capsaCache.clear(capsaId);
    return this.capsaService.deleteCapsa(capsaId);
  }

  /**
   * Download and decrypt a file. The file's metadata is taken from the capsa as this client
   * verified it, and the download is checked against its signed hash before it is decrypted.
   *
   * The result's `filename` is the name the sender supplied and is untrusted.
   * Write the file using `safeFilename`, joined to a directory you chose.
   * A delegate may say whom it downloads the file for with `onBehalfOf`, as for getCapsa().
   * @param capsaId - Capsa ID
   * @param fileId - File ID
   */
  async downloadFile(capsaId: string, fileId: string, options?: { onBehalfOf?: OnBehalfOf }): Promise<DecryptedFileResult> {
    // Both IDs and onBehalfOf are checked before the cache lookup and before the capsa is fetched
    assertCapsaId(capsaId);
    assertFileId(fileId);
    const onBehalfOf = options?.onBehalfOf;
    assertOnBehalfOf(onBehalfOf);
    let masterKey = this.capsaCache.getMasterKey(capsaId);
    let fileMetadata = this.capsaCache.getFileMetadata(capsaId, fileId);

    if (!masterKey || !fileMetadata) {
      await this.getCapsa(capsaId, onBehalfOf === undefined ? undefined : { onBehalfOf });
      masterKey = this.capsaCache.getMasterKey(capsaId);
      fileMetadata = this.capsaCache.getFileMetadata(capsaId, fileId);
    }

    if (!masterKey || !fileMetadata) {
      throw new CapsaraCapsaError(`File ${fileId} not found in capsa ${capsaId}`, 'FILE_NOT_FOUND', 0, { capsaId, fileId });
    }

    const ownMasterKey = Buffer.from(masterKey);
    try {
      return await this.downloadService.downloadAndDecryptFile(capsaId, fileId, ownMasterKey, fileMetadata, onBehalfOf);
    } finally {
      ownMasterKey.fill(0);
    }
  }

  async getAuditEntries(capsaId: string, filters?: GetAuditEntriesFilters): Promise<GetAuditEntriesResponse> {
    assertCapsaId(capsaId);
    return this.auditService.getAuditEntries(capsaId, filters);
  }

  async createAuditEntry(capsaId: string, entry: CreateAuditEntryRequest): Promise<CreateAuditEntryResponse> {
    assertCapsaId(capsaId);
    return this.auditService.createAuditEntry(capsaId, entry);
  }

  async getCurrentPublicKey(): Promise<PublicKeyInfo | null> {
    return this.accountClient.getCurrentPublicKey();
  }

  /**
   * Register a public key bundle as this party's key, replacing the current one.
   * @param publicKeyBundle - The public key bundle from generateKeyBundle()
   * @param fingerprint - Its fingerprint (`publicKeyFingerprint` from generateKeyBundle())
   */
  async addPublicKey(publicKeyBundle: PublicKeyBundle, fingerprint: string, reason?: string): Promise<PublicKeyInfo> {
    return this.accountClient.addPublicKey(publicKeyBundle, fingerprint, reason);
  }

  async getKeyHistory(): Promise<KeyHistoryEntry[]> {
    return this.accountClient.getKeyHistory();
  }

  /**
   * Generate a new key bundle, register it and start using it. The whole bundle is replaced.
   * The earlier private key bundle is kept by this client for capsas already received; store
   * the new `keyBundle.privateKeyBundle` and keep the earlier one, because no capsa is re-wrapped.
   */
  async rotateKey(options?: RotateKeyOptions): Promise<{ keyBundle: GeneratedKeyBundle; serverInfo: PublicKeyInfo }> {
    const result = await this.accountClient.rotateKey(options);
    const newKey = loadUsablePrivateKey(result.keyBundle.privateKeyBundle);
    // The earlier key stays in use as a previous key (received capsas are never re-wrapped), so
    // it is kept, not overwritten; destroy() overwrites it with the rest
    const oldKey = this.creatorPrivateKey;
    if (oldKey && oldKey.fingerprint !== newKey.fingerprint) {
      this.rememberPreviousKey(oldKey);
    }
    this.creatorPrivateKey = newKey;
    this.capsaCache.clearAll();
    return result;
  }

  async getLimits(): Promise<SystemLimits> {
    return this.limitsManager.getLimits();
  }

  /**
   * Generate a key bundle for a party: the public key bundle to register with addPublicKey() and
   * the private key bundle text to store securely and pass to setPrivateKey(). Every key in it is
   * generated for this bundle; never assemble a bundle from existing keys.
   */
  static async generateKeyBundle(): Promise<GeneratedKeyBundle> {
    return generateKeyBundle();
  }

  clearCache(): void {
    this.capsaCache.clearAll();
  }

  /** Release all resources and securely clear cached keys. */
  async destroy(): Promise<void> {
    this.capsaCache.clearAll();
    this.inFlightCapsaFetches.clear();
    this.creatorId = null;
    // The seeds and scalars this client holds are overwritten, not only dropped
    for (const bundle of [this.creatorPrivateKey, ...this.previousPrivateKeys]) {
      if (bundle) zeroPrivateKeyBundle(bundle);
    }
    this.creatorPrivateKey = null;
    this.previousPrivateKeys = [];

    // Fire-and-forget server-side logout
    await this.authService.logout().catch(() => {});
  }
}
