/**
 * Typed loader for the shared parity vectors.
 * @file tests/fixtures/parity-vectors.ts
 */

import { readFileSync } from 'fs';
import { fileURLToPath } from 'url';

/** Numeric limits the server reports. */
export interface LimitsShape {
  maxFileSize: number;
  maxFilesPerCapsa: number;
  maxTotalSize: number;
  maxRequestSize: number;
  maxRequestFieldBytes: number;
  maxFilesPerRequest: number;
  maxExpirationDays: number;
}

/** One gzip vector: a payload and whether it is expected to be compressed. */
export interface GzipCase {
  name: string;
  kind: 'repeat' | 'base64';
  byte?: number;
  length?: number;
  data?: string;
  compressed: boolean;
}

/** How a JWT vector sets `exp`: omitted, or a literal value (absent: one hour ahead). */
export interface JwtExpOverride {
  omit?: boolean;
  value?: unknown;
}

/** One JWT vector: claims (any JSON type), an optional raw payload, and the expected messages. */
export interface JwtCase {
  name: string;
  iss?: unknown;
  aud?: unknown;
  exp?: JwtExpOverride;
  /** When present, raw JSON text spliced in verbatim as the `exp` member (for values JSON parsers mangle). */
  expRaw?: string;
  /** When present, raw JSON text spliced in verbatim as the `iss` member (for values fixture loaders reject). */
  issRaw?: string;
  /** When present, raw JSON text spliced in verbatim as the `aud` member (for values fixture loaders reject). */
  audRaw?: string;
  /** The signature segment; absent means a placeholder. An empty string is a legal compact token form. */
  signature?: string;
  /** When present, the expiry the token must yield in milliseconds, or null for no expiry. */
  expectedExpiresAtMs?: number | null;
  /** When present, the whole payload segment is this value instead of a claims object. */
  payload?: unknown;
  messages: string[];
}

/** One limits vector: a response body and the limits it normalizes to. */
export interface LimitsCase {
  name: string;
  body: unknown;
  expected: LimitsShape;
}

/** Shape of parity-vectors.json. */
export interface ParityVectors {
  version: number;
  defaults: {
    retry: { maxRetries: number; baseDelayMs: number; maxDelayMs: number; maxServerHintMs: number };
    timeout: { connectMs: number; apiMs: number; downloadMs: number; uploadMs: number };
    capsaCache: { ttlMs: number; maxSize: number };
    limitsCache: { ttlMs: number; fallbackTtlMs: number };
    downloadUrlExpiresMinutes: number;
  };
  userAgent: {
    pattern: string;
    customSuffix: string;
    acceptedSuffixes: string[];
    rejectedSuffixes: string[];
    rejectedMessage: string;
  };
  gzip: {
    threshold: number;
    cases: GzipCase[];
  };
  jwt: {
    expectedIssuer: string;
    expectedAudience: string;
    cases: JwtCase[];
  };
  limits: {
    fallback: LimitsShape;
    cases: LimitsCase[];
  };
  invalidResponse: {
    code: string;
    statusCode: number;
    listMessage: string;
    partyKeysMessage: string;
    authMessage: string;
  };
  dates: {
    /** The sentence every date error ends with. */
    rule: string;
    /** RFC 3339 date-times every sender accepts, with the instant they mean. */
    accepted: Array<{ text: string; ms: number }>;
    /** Texts every sender refuses with VALIDATION_ERROR. */
    rejected: string[];
  };
  structured: {
    /** What a sender says when given structured data that is not an object. */
    senderMessage: string;
    /** The reason a receiver puts in its CONTENT_DECRYPTION_FAILED message. */
    receiverReason: string;
    receiverCode: string;
    /** Decrypted structured JSON texts every receiver refuses. */
    nonObjectJson: string[];
  };
  /** The party-keys body the server sends, and bodies that are not it: each REFUSED with INVALID_RESPONSE and `message` in TS, Java, .NET and Rust. */
  partyKeys: {
    message: string;
    valid: { parties: Array<{ id: string; publicKeyBundle: Record<string, string>; fingerprint: string; isDelegate?: string[] }> };
    malformed: Array<{ name: string; body: unknown }>;
  };
  /** List bodies: `accepted` give the stated pagination (with `callerLimit` sent as the filter), `rejected` are INVALID_RESPONSE with `message`, in all 7 SDKs. */
  listPagination: {
    callerLimit: number;
    message: string;
    accepted: Array<{ name: string; body: unknown; limit: number; hasMore: boolean; nextCursor: string | null; prevCursor: string | null }>;
    rejected: Array<{ name: string; body: unknown }>;
  };
  wire: {
    expiration: { instant: string; uploadText: string };
    keychainEntryKeys: string[];
  };
}

const fixturePath = fileURLToPath(new URL('./parity-vectors.json', import.meta.url));

/** The shared parity vectors, parsed once. */
export const parityVectors = JSON.parse(readFileSync(fixturePath, 'utf-8')) as ParityVectors;
