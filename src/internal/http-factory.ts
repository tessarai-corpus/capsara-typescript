/**
 * HTTP client factory - eliminates HTTP setup duplication across services
 * @file capsara.sdk/typescript/src/internal/http-factory.ts
 */

import axios, { AxiosInstance } from 'axios';
import {
  createHttpAgent,
  createHttpsAgent,
  DEFAULT_TIMEOUT_CONFIG,
  type HttpTimeoutConfig,
} from './config/http-client.js';
import { addRetryInterceptor, type RetryConfig } from './config/retry-interceptor.js';
import { SDK_VERSION, buildUserAgent } from './version.js';

/**
 * Options for creating an HTTP client
 */
export interface HttpClientOptions {
  /** API base URL */
  baseUrl: string;
  /** Timeout configuration */
  timeout?: Partial<HttpTimeoutConfig>;
  /** Retry configuration */
  retry?: RetryConfig;
  /** Function to get auth token (for authenticated requests) */
  getToken?: () => string | null;
  /** Custom user agent string to append to default SDK user agent */
  userAgent?: string;
}

export type { RetryLogger } from './config/retry-interceptor.js';

/**
 * Create a configured axios instance with retry and optional auth
 *
 * This factory eliminates the HTTP setup duplication found in AuthClient,
 * KeyManager, LimitsManager, AccountClient, and CapsaraClient.
 *
 * @param options - HTTP client configuration
 * @returns Configured axios instance
 */
export function createHttpClient(options: HttpClientOptions): AxiosInstance {
  const timeoutConfig = { ...DEFAULT_TIMEOUT_CONFIG, ...options.timeout };

  const axiosConfig = {
    baseURL: options.baseUrl,
    timeout: timeoutConfig.apiTimeout,
    httpAgent: createHttpAgent(timeoutConfig),
    httpsAgent: createHttpsAgent(timeoutConfig),
    headers: {
      'User-Agent': buildUserAgent(options.userAgent),
      'X-SDK-Version': SDK_VERSION,
    },
  };

  const axiosInstance = axios.create(axiosConfig);

  // Add retry interceptor
  addRetryInterceptor(axiosInstance, options.retry);

  // Add auth interceptor if token getter provided
  if (options.getToken) {
    const getToken = options.getToken;
    axiosInstance.interceptors.request.use((config) => {
      const token = getToken();
      if (token) {
        config.headers.Authorization = `Bearer ${token}`;
      }
      return config;
    });
  }

  return axiosInstance;
}
