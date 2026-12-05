/** System limits management with caching. */

import axios, { AxiosInstance } from 'axios';
import type { SystemLimits } from '../../types/index.js';
import {
  createAxiosConfig,
  configureRetryInterceptor,
  DEFAULT_TIMEOUT_CONFIG,
  type HttpTimeoutConfig,
} from '../config/http-client.js';
import type { RetryConfig } from '../config/retry-interceptor.js';
import { silentLogger, type SdkLogger } from '../logging.js';

interface CachedLimits {
  limits: SystemLimits;
  cachedAt: number;
  ttl: number;
}

const FALLBACK_LIMITS: Required<SystemLimits> = {
  maxFileSize: 50 * 1024 * 1024, // 50MB
  maxFilesPerCapsa: 500, // Matches server's MAX_FILES_PER_CAPSA
  maxTotalSize: 1024 * 1024 * 1024, // 1 GiB per capsa
  maxRequestSize: 2 * 1024 * 1024 * 1024, // 2GB per request, matches MAX_REQUEST_SIZE
  maxRequestFieldBytes: 64 * 1024 * 1024,
  maxFilesPerRequest: 500,
  maxExpirationDays: 3650,
};

type LimitKey = Exclude<keyof SystemLimits, 'maxExpirationDays'>;

/** A field value is used only when it is a finite JSON number above zero. */
function positiveNumber(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isFinite(value) && value > 0 ? value : undefined;
}

/**
 * Reads each limit separately from a `/api/limits` body.
 * A field is used only when it is a finite number above zero; any other field takes its own fallback.
 * Fractions follow one rule per field: `maxFileSize` and `maxTotalSize` floor (they may reach 0),
 * `maxRequestSize`, `maxRequestFieldBytes` and `maxFilesPerRequest` floor to at least 1,
 * `maxFilesPerCapsa` ceils, and `maxExpirationDays` stays as sent.
 * @param body - The parsed response body
 * @returns The limits, or `null` when the body is not an object (the whole fallback applies)
 */
export function parseLimits(body: unknown): SystemLimits | null {
  if (body === null || typeof body !== 'object' || Array.isArray(body)) {
    return null;
  }
  const record = body as Record<string, unknown>;
  const floored = (key: LimitKey, min: number): number => {
    const v = positiveNumber(record[key]);
    return v === undefined ? FALLBACK_LIMITS[key] : Math.max(min, Math.floor(v));
  };
  const ceiled = (key: LimitKey): number => {
    const v = positiveNumber(record[key]);
    return v === undefined ? FALLBACK_LIMITS[key] : Math.ceil(v);
  };
  const days = positiveNumber(record['maxExpirationDays']);
  return {
    maxFileSize: floored('maxFileSize', 0),
    maxFilesPerCapsa: ceiled('maxFilesPerCapsa'),
    maxTotalSize: floored('maxTotalSize', 0),
    maxRequestSize: floored('maxRequestSize', 1),
    maxRequestFieldBytes: floored('maxRequestFieldBytes', 1),
    maxFilesPerRequest: floored('maxFilesPerRequest', 1),
    maxExpirationDays: days ?? FALLBACK_LIMITS.maxExpirationDays,
  };
}

export class LimitsManager {
  private axiosInstance: AxiosInstance;
  private cachedLimits: CachedLimits | null = null;
  private readonly cacheTTL: number = 7 * 24 * 60 * 60 * 1000; // 7 days in milliseconds
  private readonly fallbackTTL: number = 60 * 1000;
  private readonly logger: SdkLogger;

  constructor(
    baseUrl: string,
    timeout?: Partial<HttpTimeoutConfig>,
    retry?: RetryConfig,
    userAgent?: string,
    logger: SdkLogger = silentLogger
  ) {
    this.logger = logger;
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
  }

  private async fetchLimits(): Promise<{ limits: SystemLimits; fromApi: boolean }> {
    let data: unknown;
    try {
      data = (await this.axiosInstance.get<unknown>('/api/limits')).data;
    } catch {
      data = undefined;
    }
    const parsed = parseLimits(data);
    if (parsed) {
      return { limits: parsed, fromApi: true };
    }
    this.logger('Could not fetch system limits, using fallback values');
    return { limits: { ...FALLBACK_LIMITS }, fromApi: false };
  }

  async getLimits(): Promise<SystemLimits> {
    if (this.cachedLimits) {
      const age = Date.now() - this.cachedLimits.cachedAt;

      if (age < this.cachedLimits.ttl) {
        return this.cachedLimits.limits;
      }

      this.cachedLimits = null;
    }

    const { limits, fromApi } = await this.fetchLimits();

    this.cachedLimits = {
      limits,
      cachedAt: Date.now(),
      ttl: fromApi ? this.cacheTTL : this.fallbackTTL,
    };

    return limits;
  }

  clearCache(): void {
    this.cachedLimits = null;
  }

  static getFallbackLimits(): SystemLimits {
    return { ...FALLBACK_LIMITS };
  }
}
