/** Party key management for fetching public keys. */

import axios, { AxiosInstance } from 'axios';
import type { PartyKey } from '../../types/index.js';
import { CapsaraError } from '../../errors/capsara-error.js';
import type { JsonPath } from '../crypto/json-text.js';
import { SuiteError, TextEncodingError, UNPARSED_BODY, parseJsonBody, type SuiteCode } from '../crypto/suite.js';
import {
  createAxiosConfig,
  configureRetryInterceptor,
  DEFAULT_TIMEOUT_CONFIG,
  type HttpTimeoutConfig,
} from '../config/http-client.js';
import type { RetryConfig } from '../config/retry-interceptor.js';
import { addTokenRefreshInterceptor, type TokenRefresher } from '../config/token-refresh.js';

export const MAX_PARTY_IDS_PER_REQUEST = 500;

/** A fault inside a party's public key bundle is that bundle's error; anywhere else it is the response's. */
function partyKeysFaultCode(path: JsonPath): SuiteCode {
  return path[0] === 'parties' && typeof path[1] === 'number' && path[2] === 'publicKeyBundle' ? 'INVALID_PUBLIC_KEY' : 'VALIDATION_ERROR';
}

export interface KeyManagerOptions {
  timeout?: Partial<HttpTimeoutConfig>;
  retry?: RetryConfig;
  tokenRefresher?: TokenRefresher;
  userAgent?: string;
}

export class KeyManager {
  private axiosInstance: AxiosInstance;

  constructor(
    baseUrl: string,
    getToken: () => string | null,
    options?: KeyManagerOptions
  ) {
    const timeoutConfig = {
      ...DEFAULT_TIMEOUT_CONFIG,
      ...options?.timeout,
    };

    const axiosConfig = createAxiosConfig(
      baseUrl,
      timeoutConfig.apiTimeout,
      timeoutConfig,
      options?.userAgent
    );
    this.axiosInstance = axios.create(axiosConfig);

    configureRetryInterceptor(this.axiosInstance, options?.retry);

    this.axiosInstance.interceptors.request.use((config) => {
      const token = getToken();
      if (token) {
        config.headers.Authorization = `Bearer ${token}`;
      }
      return config;
    });

    if (options?.tokenRefresher) {
      addTokenRefreshInterceptor(this.axiosInstance, options.tokenRefresher);
    }
  }

  async fetchPartyKeys(partyIds: string[]): Promise<PartyKey[]> {
    const ids = Array.from(new Set(partyIds));
    const parties = new Map<string, PartyKey>();

    for (let start = 0; start < ids.length; start += MAX_PARTY_IDS_PER_REQUEST) {
      let data: unknown;
      try {
        const response = await this.axiosInstance.post<unknown>(
          '/api/party/keys',
          { ids: ids.slice(start, start + MAX_PARTY_IDS_PER_REQUEST) },
          UNPARSED_BODY
        );
        data = response.data;
      } catch (error) {
        throw CapsaraError.fromApiError(error);
      }
      for (const party of readPartyKeysBody(data)) {
        const existing = parties.get(party.id);
        parties.set(party.id, existing ? mergePartyKey(existing, party) : party);
      }
    }

    return Array.from(parties.values());
  }
}

/** Message of the `INVALID_RESPONSE` for a party keys body that is not what the server sends; the same text in every SDK. */
export const INVALID_PARTY_KEYS_RESPONSE_MESSAGE = 'The server returned an unexpected party keys response body.';

/**
 * Reads a party keys response body that was received unparsed. The body holds public key
 * bundles, so the SDK parses the text itself: a member name that appears twice is refused, never
 * silently resolved to one of the two values. A body that is not valid text, not JSON or not the
 * shape the server sends (`parties` is always an array) fails the whole call with
 * `INVALID_RESPONSE`, in every SDK alike: nothing is dropped or defaulted silently.
 */
export function readPartyKeysBody(body: unknown): PartyKey[] {
  let data: unknown;
  try {
    data = parseJsonBody(body, partyKeysFaultCode);
  } catch (error) {
    // Bytes that are not valid text are not an answer the server sends, like text that is not JSON
    if (error instanceof SuiteError && !(error instanceof TextEncodingError)) {
      throw new CapsaraError(error.message, error.code, 0);
    }
    throw new CapsaraError(INVALID_PARTY_KEYS_RESPONSE_MESSAGE, 'INVALID_RESPONSE', 0);
  }
  if (typeof data !== 'object' || data === null || Array.isArray(data)) {
    throw new CapsaraError(INVALID_PARTY_KEYS_RESPONSE_MESSAGE, 'INVALID_RESPONSE', 0);
  }
  const received = (data as { parties?: unknown }).parties;
  if (!Array.isArray(received)) {
    throw new CapsaraError(INVALID_PARTY_KEYS_RESPONSE_MESSAGE, 'INVALID_RESPONSE', 0);
  }
  return readPartyKeyRecords(received);
}

/**
 * The party record the server sends: `id`, `publicKeyBundle` and `fingerprint` are always written,
 * so `id` and `fingerprint` are required non-empty strings and `publicKeyBundle` is present;
 * `isDelegate` is sent only for a delegate and is then a list of party ids. A missing or null
 * required field, or anything else in `isDelegate`, is not the server's shape and fails the call.
 * Whether the bundle is a valid CAPSARA-PQ1 bundle (`INVALID_PUBLIC_KEY`), and whether the
 * fingerprint is its fingerprint (`FINGERPRINT_MISMATCH`), is checked by the builder before it
 * wraps to it.
 */
/**
 * Reads the party key records of a key service answer. A record that is not the server's shape
 * (a missing, non-string or empty `id` or `fingerprint`, no `publicKeyBundle`, a malformed
 * `isDelegate`) refuses the whole answer with `INVALID_RESPONSE`; the fingerprint a sender could
 * compute is never used in place of a missing one.
 */
export function readPartyKeyRecords(records: readonly unknown[]): PartyKey[] {
  const seen = new Set<string>();
  return records.map((record) => {
    if (!isPartyKey(record)) {
      throw new CapsaraError(INVALID_PARTY_KEYS_RESPONSE_MESSAGE, 'INVALID_RESPONSE', 0);
    }
    // An answer that names one party twice is not what the server sends: the whole response is
    // refused, and neither record is picked
    if (seen.has(record.id)) {
      throw new CapsaraError(INVALID_PARTY_KEYS_RESPONSE_MESSAGE, 'INVALID_RESPONSE', 0);
    }
    seen.add(record.id);
    return record;
  });
}

function isPartyKey(value: unknown): value is PartyKey {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const party = value as Record<string, unknown>;
  const delegate = party.isDelegate;
  return (
    typeof party.id === 'string' && party.id.length > 0 &&
    party.publicKeyBundle !== undefined && party.publicKeyBundle !== null &&
    typeof party.fingerprint === 'string' && party.fingerprint.length > 0 &&
    (delegate === undefined || (Array.isArray(delegate) && delegate.every((id) => typeof id === 'string')))
  );
}

function mergePartyKey(existing: PartyKey, next: PartyKey): PartyKey {
  const actingFor = [existing.isDelegate, next.isDelegate].flatMap(value => (Array.isArray(value) ? value : []));
  if (actingFor.length === 0) {
    return existing.isDelegate === undefined && next.isDelegate !== undefined ? { ...existing, isDelegate: next.isDelegate } : existing;
  }
  return { ...existing, isDelegate: Array.from(new Set(actingFor)) };
}
