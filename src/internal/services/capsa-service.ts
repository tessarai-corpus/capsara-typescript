/** Capsa CRUD operations service. */

import type { AxiosInstance } from 'axios';
import {
  decryptCapsa,
  parseCapsaText,
  type DecryptCapsaOptions,
  type DecryptedCapsa,
  type PrivateKeyInput,
} from '../decryptor/capsa-decryptor.js';
import { CapsaraCapsaError } from '../../errors/capsa-error.js';
import { CapsaraError } from '../../errors/capsara-error.js';
import { UNPARSED_BODY } from '../crypto/suite.js';
import { assertCapsaId } from '../utils/capsa-id.js';
import { assertOnBehalfOf, onBehalfOfQuery, recordedOnBehalfOf } from '../utils/on-behalf-of.js';
import { parseRfc3339Ms, RFC3339_RULE } from '../utils/rfc3339.js';
import type { Capsa, CapsaListFilters, CapsaListResponse, CapsaSummary, OnBehalfOf } from '../../types/index.js';

/** Message of the `INVALID_RESPONSE` for a list body that is not what the server sends; the same text in every SDK. */
export const INVALID_LIST_RESPONSE_MESSAGE = 'The server returned an unexpected capsa list response body.';

const isString = (value: unknown): value is string => typeof value === 'string';

/** The list item shape the server sends: id, createdAt and creator strings, status and expiresAt optional. */
function isCapsaSummary(value: unknown): value is CapsaSummary {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const item = value as Record<string, unknown>;
  return (
    isString(item.id) && item.id.length > 0 &&
    isString(item.createdAt) &&
    isString(item.creator) &&
    (item.status === undefined || item.status === null || isString(item.status)) &&
    (item.expiresAt === undefined || isString(item.expiresAt))
  );
}

/**
 * The pagination shape the server sends. One rule in every SDK: a missing or null `pagination`, or
 * a null field inside it, counts as absent (defaults apply, the caller's limit is kept); a limit
 * that is not a non-negative integer, or any other field of the wrong type, is INVALID_RESPONSE.
 */
/** The largest pagination limit any SDK represents (a signed 32-bit integer). */
const MAX_PAGINATION_LIMIT = 2_147_483_647;

/**
 * A pagination limit is a JSON number with an integral value in [0, 2147483647]: `20.0` counts as
 * 20 (JSON.parse cannot tell them apart), `20.5`, a negative value and anything above the maximum
 * are not the server's shape. The same rule in every SDK.
 */
function isPaginationLimit(value: unknown): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0 && value <= MAX_PAGINATION_LIMIT;
}

function isPagination(value: unknown): value is Partial<CapsaListResponse['pagination']> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const page = value as Record<string, unknown>;
  return (
    (page.limit == null || isPaginationLimit(page.limit)) &&
    (page.hasMore == null || typeof page.hasMore === 'boolean') &&
    (page.nextCursor == null || isString(page.nextCursor)) &&
    (page.prevCursor == null || isString(page.prevCursor))
  );
}

const DATE_FILTERS = ['startDate', 'endDate', 'expiringBefore'] as const;

/**
 * The server reads the three date filters as RFC 3339 only; every SDK refuses anything else before
 * the request, with VALIDATION_ERROR and the shared rule, as it does for a capsa's expiration.
 */
function assertDateFilters(filters: CapsaListFilters | undefined): void {
  for (const name of DATE_FILTERS) {
    const value = filters?.[name];
    if (value !== undefined && parseRfc3339Ms(value) === undefined) {
      throw new CapsaraError(`Invalid ${name}: ${value}. ${RFC3339_RULE}`, 'VALIDATION_ERROR', 0);
    }
  }
}

export interface CapsaServiceOptions {
  axiosInstance: AxiosInstance;
}

export class CapsaService {
  private http: AxiosInstance;

  constructor(options: CapsaServiceOptions) {
    this.http = options.axiosInstance;
  }

  /**
   * Fetch a capsa without verifying or decrypting it. The response is read as bytes and parsed
   * by the SDK itself, so that a duplicate member name is refused instead of silently dropped.
   */
  async getCapsa(capsaId: string, onBehalfOf?: OnBehalfOf): Promise<Capsa> {
    return (await this.#fetchCapsa(capsaId, onBehalfOf)).capsa;
  }

  /** The capsa, and for a delegate the recipients the server recorded this open for. */
  async #fetchCapsa(capsaId: string, onBehalfOf?: OnBehalfOf): Promise<{ capsa: Capsa; recordedFor: string[] | undefined }> {
    assertCapsaId(capsaId);
    assertOnBehalfOf(onBehalfOf);
    let data: unknown;
    try {
      const response = await this.http.get<unknown>(`/api/capsas/${capsaId}${onBehalfOfQuery(onBehalfOf)}`, UNPARSED_BODY);
      data = response.data;
    } catch (error) {
      throw CapsaraCapsaError.fromApiError(error);
    }
    const invalidResponse = (): CapsaraCapsaError =>
      new CapsaraCapsaError(
        `The server returned an unexpected response body for capsa ${capsaId}.`,
        'INVALID_RESPONSE',
        0,
        { capsaId }
      );
    let capsa: unknown;
    try {
      capsa = parseCapsaText(data, capsaId);
    } catch (error) {
      if (error instanceof CapsaraCapsaError) throw error;
      throw invalidResponse();
    }
    if (typeof capsa !== 'object' || capsa === null || Array.isArray(capsa)) {
      throw invalidResponse();
    }
    // For a delegate, the server states whom it recorded this open for next to the capsa. It is
    // not part of the capsa, so it is taken off before the capsa is verified.
    const { onBehalfOf: stated, ...rest } = capsa as Record<string, unknown>;
    const recordedFor = recordedOnBehalfOf(stated);
    if (recordedFor === null) throw invalidResponse();
    return { capsa: rest as unknown as Capsa, recordedFor };
  }

  /**
   * Fetch a capsa, verify it and decrypt it. The response must be the capsa that was asked for.
   * @param onBehalfOf - For a delegate: whom this open is for
   */
  async getDecryptedCapsa(
    capsaId: string,
    privateKey: PrivateKeyInput,
    options: Omit<DecryptCapsaOptions, 'requestedId' | 'localKeychain'> = {},
    onBehalfOf?: OnBehalfOf
  ): Promise<DecryptedCapsa> {
    const { capsa, recordedFor } = await this.#fetchCapsa(capsaId, onBehalfOf);
    // A fetched capsa is never treated as a local one: its keychain.digests must be present
    const decrypted = decryptCapsa(capsa, privateKey, { ...options, requestedId: capsaId, localKeychain: false });
    // Set on the same object: a copy would lose the master key, which is not enumerable
    if (recordedFor !== undefined) decrypted.onBehalfOf = recordedFor;
    return decrypted;
  }

  async listCapsas(filters?: CapsaListFilters): Promise<CapsaListResponse> {
    assertDateFilters(filters);
    let data: unknown;
    try {
      const response = await this.http.get<unknown>('/api/capsas', {
        params: filters as Record<string, unknown>,
      });
      data = response.data;
    } catch (error) {
      throw CapsaraCapsaError.fromApiError(error);
    }

    // A body or item that is not what the server sends fails the whole call, in every SDK alike:
    // nothing is dropped or defaulted silently.
    if (typeof data !== 'object' || data === null || Array.isArray(data)) {
      throw new CapsaraCapsaError(INVALID_LIST_RESPONSE_MESSAGE, 'INVALID_RESPONSE', 0);
    }
    const body = data as { capsas?: unknown; pagination?: unknown };
    if (!Array.isArray(body.capsas) || !body.capsas.every(isCapsaSummary)) {
      throw new CapsaraCapsaError(INVALID_LIST_RESPONSE_MESSAGE, 'INVALID_RESPONSE', 0);
    }
    if (body.pagination != null && !isPagination(body.pagination)) {
      throw new CapsaraCapsaError(INVALID_LIST_RESPONSE_MESSAGE, 'INVALID_RESPONSE', 0);
    }
    const page = body.pagination ?? {};
    return {
      capsas: body.capsas,
      pagination: {
        limit: page.limit ?? filters?.limit ?? 20,
        hasMore: page.hasMore ?? false,
        nextCursor: page.nextCursor ?? undefined,
        prevCursor: page.prevCursor ?? undefined,
      },
    };
  }

  async deleteCapsa(capsaId: string): Promise<void> {
    assertCapsaId(capsaId);
    try {
      await this.http.delete(`/api/capsas/${capsaId}`);
    } catch (error) {
      throw CapsaraCapsaError.fromApiError(error);
    }
  }
}
