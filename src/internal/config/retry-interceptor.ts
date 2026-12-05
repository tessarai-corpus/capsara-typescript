// Shared HTTP retry policy: 429/503 and dropped connections, honouring server hints, with capped exponential backoff.

import type { AxiosError, AxiosInstance, InternalAxiosRequestConfig } from 'axios';
import { isSdkUpgradeRequired } from '../../errors/capsara-error.js';

export interface RetryLogger {
  log: (message: string) => void;
}

export interface RetryConfig {
  /** Maximum number of retry attempts (default: 3) */
  maxRetries?: number;
  /** Base delay for exponential backoff in ms (default: 1000) */
  baseDelay?: number;
  /** Maximum delay between retries in ms, server hints included (default: 30000 = 30 seconds) */
  maxDelay?: number;
  /** Report each retry attempt through the logger (default: false) */
  enableLogging?: boolean;
  /**
   * Logger for retry messages. When set it takes them in place of the client-level `logger`,
   * which is otherwise the fallback. With neither set, retry messages are discarded.
   */
  logger?: RetryLogger;
}

const silentRetryLogger: RetryLogger = {
  log: () => {},
};

export const DEFAULT_RETRY_CONFIG: Required<RetryConfig> = {
  maxRetries: 3,
  baseDelay: 1000,
  maxDelay: 30000,
  enableLogging: false,
  logger: silentRetryLogger,
};

export function resolveRetryConfig(config: RetryConfig = {}): Required<RetryConfig> {
  return {
    maxRetries: config.maxRetries ?? DEFAULT_RETRY_CONFIG.maxRetries,
    baseDelay: config.baseDelay ?? DEFAULT_RETRY_CONFIG.baseDelay,
    maxDelay: config.maxDelay ?? DEFAULT_RETRY_CONFIG.maxDelay,
    enableLogging: config.enableLogging ?? DEFAULT_RETRY_CONFIG.enableLogging,
    logger: config.logger ?? DEFAULT_RETRY_CONFIG.logger,
  };
}

export const MAX_SERVER_HINT_MS = 30000;

export function isRetryableStatus(status: number | undefined): boolean {
  return status === 429 || status === 503;
}

export const NETWORK_DROP_CODES: ReadonlySet<string> = new Set([
  'ECONNRESET',
  'EPIPE',
  'ECONNREFUSED',
  'ENOTFOUND',
  'EAI_AGAIN',
  'ENETUNREACH',
  'ENETDOWN',
  'EHOSTUNREACH',
]);

export const TIMEOUT_CODES: ReadonlySet<string> = new Set(['ECONNABORTED', 'ETIMEDOUT', 'ESOCKETTIMEDOUT']);

export type FailureKind = 'status' | 'network' | 'timeout' | 'none';

export function classifyFailure(error: unknown): FailureKind {
  if (typeof error !== 'object' || error === null) return 'none';
  const err = error as { response?: { status?: number; data?: unknown }; code?: unknown };
  if (err.response) {
    if (isSdkUpgradeRequired(err.response.status, err.response.data)) return 'none';
    return isRetryableStatus(err.response.status) ? 'status' : 'none';
  }
  if (typeof err.code !== 'string') return 'none';
  if (NETWORK_DROP_CODES.has(err.code)) return 'network';
  if (TIMEOUT_CODES.has(err.code)) return 'timeout';
  return 'none';
}

export function isRetryableFailure(kind: FailureKind, method: string | undefined): boolean {
  if (kind === 'status' || kind === 'network') return true;
  if (kind === 'timeout') return (method ?? 'get').toLowerCase() !== 'post';
  return false;
}

function parseRetryAfterHeader(retryAfter: string): number | null {
  const trimmed = retryAfter.trim();
  if (/^\d+(\.\d+)?$/.test(trimmed)) {
    return parseFloat(trimmed) * 1000;
  }
  const date = new Date(trimmed);
  if (!isNaN(date.getTime())) {
    return Math.max(date.getTime() - Date.now(), 0);
  }
  return null;
}

function parseBody(data: unknown): unknown {
  // A response read as bytes (a capsa fetch) carries its error body as bytes too
  const text = Buffer.isBuffer(data) ? data.toString('utf-8') : data;
  if (typeof text !== 'string') return text;
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return undefined;
  }
}

export function getServerSuggestedDelay(data: unknown, headers: unknown): number | null {
  const body = parseBody(data) as { error?: { retryAfter?: unknown } | null } | null | undefined;
  const bodyHint = body && typeof body === 'object' ? body.error?.retryAfter : undefined;
  if (typeof bodyHint === 'number' && Number.isFinite(bodyHint) && bodyHint >= 0) {
    return bodyHint * 1000;
  }

  const headerValue = (headers as Record<string, unknown> | undefined)?.['retry-after'];
  const header: unknown = Array.isArray(headerValue) ? (headerValue as unknown[])[0] : headerValue;
  if (typeof header === 'string' && header.length > 0) {
    return parseRetryAfterHeader(header);
  }
  return null;
}

export function calculateExponentialBackoff(retryCount: number, baseDelay: number, maxDelay: number): number {
  const exponentialDelay = baseDelay * Math.pow(2, retryCount);
  const jitter = Math.random() * 0.3 * exponentialDelay;
  return Math.floor(Math.min(exponentialDelay + jitter, maxDelay));
}

export function computeRetryDelay(
  retryCount: number,
  serverDelay: number | null,
  config: Required<RetryConfig>
): { delay: number; source: 'server suggested' | 'exponential backoff' } {
  if (serverDelay !== null) {
    return { delay: Math.min(serverDelay, config.maxDelay, MAX_SERVER_HINT_MS), source: 'server suggested' };
  }
  return {
    delay: calculateExponentialBackoff(retryCount, config.baseDelay, config.maxDelay),
    source: 'exponential backoff',
  };
}

/** Name a retryable failure for the retry message: the HTTP status, `timeout` or `network error`. */
export function describeFailure(error: unknown): string {
  const err = error as { response?: { status?: number } } | null | undefined;
  if (err?.response?.status) return String(err.response.status);
  return classifyFailure(error) === 'timeout' ? 'timeout' : 'network error';
}

/** The retry message every SDK emits, word for word. */
export function formatRetryMessage(attempt: number, maxRetries: number, failure: string, delayMs: number): string {
  return `[Capsara SDK] Retry ${attempt}/${maxRetries} for ${failure} - waiting ${Math.round(delayMs)}ms`;
}

export function sleep(ms: number): Promise<void> {
  return new Promise(resolve => globalThis.setTimeout(resolve, ms));
}

interface AxiosConfigWithRetry extends InternalAxiosRequestConfig {
  __retryCount?: number;
}

export function addRetryInterceptor(
  axiosInstance: AxiosInstance,
  config: RetryConfig = {}
): void {
  const retryConfig = resolveRetryConfig(config);

  axiosInstance.interceptors.response.use(
    (response) => response,

    async (error: AxiosError) => {
      const requestConfig = error.config as AxiosConfigWithRetry | undefined;

      if (!requestConfig) {
        return Promise.reject(error instanceof Error ? error : new Error(String(error)));
      }

      requestConfig.__retryCount ??= 0;

      const kind = classifyFailure(error);
      if (!isRetryableFailure(kind, requestConfig.method) || requestConfig.__retryCount >= retryConfig.maxRetries) {
        return Promise.reject(error);
      }

      const serverDelay = error.response ? getServerSuggestedDelay(error.response.data, error.response.headers) : null;
      const { delay } = computeRetryDelay(requestConfig.__retryCount, serverDelay, retryConfig);
      requestConfig.__retryCount++;

      if (retryConfig.enableLogging) {
        retryConfig.logger.log(
          formatRetryMessage(requestConfig.__retryCount, retryConfig.maxRetries, describeFailure(error), delay)
        );
      }

      await sleep(delay);
      return axiosInstance.request(requestConfig);
    }
  );
}
