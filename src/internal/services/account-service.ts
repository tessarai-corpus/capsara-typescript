/** Account management client for key rotation and account operations. */

import axios, { AxiosInstance } from 'axios';
import { generateKeyBundle, type GeneratedKeyBundle } from '../crypto/key-generator.js';
import type { JsonPath } from '../crypto/json-text.js';
import { SuiteError, TextEncodingError, UNPARSED_BODY, parseJsonBody, type SuiteCode } from '../crypto/suite.js';
import type { PublicKeyBundle } from '../types.js';
import { CapsaraAccountError } from '../../errors/account-error.js';
import {
  createAxiosConfig,
  configureRetryInterceptor,
  DEFAULT_TIMEOUT_CONFIG,
  type HttpTimeoutConfig,
} from '../config/http-client.js';
import type { RetryConfig } from '../config/retry-interceptor.js';
import { addTokenRefreshInterceptor, type TokenRefresher } from '../config/token-refresh.js';

export interface PublicKeyInfo {
  publicKeyBundle: PublicKeyBundle;
  keyFingerprint: string;
  createdAt: string;
  isActive: boolean;
}

export interface KeyHistoryEntry {
  keyFingerprint: string;
  rotatedAt: string;
  rotatedBy: string;
  reason?: string;
  envelopesAffected: number | null;
}

export interface RotateKeyOptions {
  /**
   * Called with the new key bundle before it is registered, so the application can store the
   * private key bundle first. If it throws, nothing is registered.
   */
  onKeyBundleGenerated?: (keyBundle: GeneratedKeyBundle) => void | Promise<void>;
  reason?: string;
}

function requireObject<T>(data: unknown): T {
  if (typeof data !== 'object' || data === null || Array.isArray(data)) {
    throw new CapsaraAccountError('The server returned an unexpected response body.', 'INVALID_RESPONSE', 0);
  }
  return data as T;
}

/** A fault inside the public key bundle of a key response is that bundle's error. */
function keyResponseFaultCode(path: JsonPath): SuiteCode {
  return path[0] === 'publicKeyBundle' ? 'INVALID_PUBLIC_KEY' : 'VALIDATION_ERROR';
}

/**
 * A key response, read unparsed and parsed by the SDK itself: it holds a public key bundle, so a
 * member name that appears twice is refused, never silently resolved to one of the two values.
 */
function parseKeyResponse<T>(data: unknown): T {
  let parsed: unknown;
  try {
    parsed = parseJsonBody(data, keyResponseFaultCode);
  } catch (error) {
    // Bytes that are not valid text are not an answer the server sends, like text that is not JSON
    if (error instanceof SuiteError && !(error instanceof TextEncodingError)) {
      throw new CapsaraAccountError(error.message, error.code, 0);
    }
    throw new CapsaraAccountError('The server returned an unexpected response body.', 'INVALID_RESPONSE', 0);
  }
  return requireObject<T>(parsed);
}

export class AccountClient {
  private axiosInstance: AxiosInstance;

  constructor(
    baseUrl: string,
    getToken: () => string | null,
    timeout?: Partial<HttpTimeoutConfig>,
    retry?: RetryConfig,
    tokenRefresher?: TokenRefresher,
    userAgent?: string
  ) {
    const timeoutConfig = {
      ...DEFAULT_TIMEOUT_CONFIG,
      ...timeout,
    };

    const axiosConfig = createAxiosConfig(
      baseUrl,
      timeoutConfig.apiTimeout,
      timeoutConfig,
      userAgent
    );
    this.axiosInstance = axios.create(axiosConfig);

    configureRetryInterceptor(this.axiosInstance, retry);

    this.axiosInstance.interceptors.request.use((config) => {
      const token = getToken();
      if (token) {
        config.headers.Authorization = `Bearer ${token}`;
      }
      return config;
    });

    if (tokenRefresher) {
      addTokenRefreshInterceptor(this.axiosInstance, tokenRefresher);
    }
  }

  async getCurrentPublicKey(): Promise<PublicKeyInfo | null> {
    let data: { publicKeyBundle?: PublicKeyBundle | null; publicKeyFingerprint?: string | null };
    try {
      const response = await this.axiosInstance.get<unknown>('/api/account/key', UNPARSED_BODY);
      data = parseKeyResponse<typeof data>(response.data);
    } catch (error) {
      throw CapsaraAccountError.fromApiError(error);
    }

    if (!data.publicKeyBundle) return null;

    return {
      publicKeyBundle: data.publicKeyBundle,
      keyFingerprint: data.publicKeyFingerprint ?? '',
      createdAt: '', // API does not return this
      isActive: true,
    };
  }

  /**
   * Register a public key bundle as this account's key, replacing the current one.
   * @param publicKeyBundle - The public key bundle from generateKeyBundle()
   * @param fingerprint - Its fingerprint; the server recomputes it and refuses a mismatch
   */
  async addPublicKey(publicKeyBundle: PublicKeyBundle, fingerprint: string, reason?: string): Promise<PublicKeyInfo> {
    try {
      const response = await this.axiosInstance.post<unknown>(
        '/api/account/key',
        {
          publicKeyBundle,
          publicKeyFingerprint: fingerprint,
          ...(reason && { reason })
        },
        UNPARSED_BODY
      );
      const data = parseKeyResponse<{ publicKeyBundle: PublicKeyBundle; publicKeyFingerprint: string }>(response.data);

      return {
        publicKeyBundle: data.publicKeyBundle,
        keyFingerprint: data.publicKeyFingerprint,
        createdAt: new Date().toISOString(), // API doesn't return this, use current time
        isActive: true, // Newly added keys are always active
      };
    } catch (error) {
      throw CapsaraAccountError.fromApiError(error);
    }
  }

  async getKeyHistory(): Promise<KeyHistoryEntry[]> {
    try {
      const response = await this.axiosInstance.get<unknown>('/api/account/key/history');
      const data = requireObject<{ keyHistory?: KeyHistoryEntry[] | null }>(response.data);

      return (data.keyHistory ?? []).map(e => ({
        keyFingerprint: e.keyFingerprint,
        rotatedAt: e.rotatedAt,
        rotatedBy: e.rotatedBy,
        ...(e.reason !== undefined && e.reason !== null && { reason: e.reason }),
        envelopesAffected: e.envelopesAffected ?? null,
      }));
    } catch (error) {
      throw CapsaraAccountError.fromApiError(error);
    }
  }

  /**
   * Generate a new key bundle and register it, replacing the whole current bundle. Capsas
   * already received stay wrapped to the earlier bundle: keep its private key bundle.
   */
  async rotateKey(options?: RotateKeyOptions): Promise<{
    keyBundle: GeneratedKeyBundle;
    serverInfo: PublicKeyInfo;
  }> {
    const keyBundle = await generateKeyBundle();
    if (options?.onKeyBundleGenerated) {
      await options.onKeyBundleGenerated(keyBundle);
    }
    const serverInfo = await this.addPublicKey(keyBundle.publicKeyBundle, keyBundle.publicKeyFingerprint, options?.reason);

    return {
      keyBundle,
      serverInfo,
    };
  }
}
