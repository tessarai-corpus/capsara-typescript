import { basename } from 'path';

export type {
  KeychainEntry,
  EncryptedFile,
  CapsaSignature,
  CapsaMetadata,
  CreatorSigningKeys,
  PublicKeyBundle,
} from '../internal/types.js';

export interface PartyKey {
  id: string;
  publicKeyBundle: import('../internal/types.js').PublicKeyBundle;
  fingerprint: string;
  isDelegate?: boolean | string[];
}

export type CapsaStatus = 'active' | 'expired' | 'soft_deleted' | (string & {});

export interface Capsa {
  id: string;
  createdAt: string;
  updatedAt: string;
  status?: CapsaStatus | null;
  creator: string;
  /** The creator's signing keys and the hash of its encryption keys: what both signatures are verified against. */
  creatorSigningKeys?: import('../internal/types.js').CreatorSigningKeys;
  /** Capsa format version: "3.0.0". */
  version: string;
  /** Cryptographic suite: "CAPSARA-PQ1". */
  suite: string;
  /** Commitment to the master key, 64 lowercase hex characters. */
  keyCommitment: string;
  /** Exactly two: ML-DSA-87, then ECDSA-P384-SHA384. Both must verify. */
  signatures: import('../internal/types.js').CapsaSignature[];
  keychain: {
    /** The caller's own entry (a response), or every entry (a capsa just built). */
    keys: import('../internal/types.js').KeychainEntry[];
    /** The entry digest of every keychain entry, in keychain order (responses only). */
    digests?: string[];
  };
  files: import('../internal/types.js').EncryptedFile[];
  encryptedStructured?: string;
  structuredIV?: string;
  structuredAuthTag?: string;
  encryptedSubject?: string;
  subjectIV?: string;
  subjectAuthTag?: string;
  encryptedBody?: string;
  bodyIV?: string;
  bodyAuthTag?: string;
  accessControl: {
    expiresAt?: string;
  };
  metadata?: import('../internal/types.js').CapsaMetadata;
  totalSize: number;
}

export interface FileInput {
  path?: string;
  buffer?: Buffer;
  filename: string;
  mimetype?: string;
  compress?: boolean;
  expiresAt?: string | Date;
  /** One-way transform reference (URL or @partyId/id) */
  transform?: string;
}

// eslint-disable-next-line @typescript-eslint/no-redeclare -- intentional companion object pattern
export const FileInput = {
  fromPath(filePath: string, filename?: string, mimetype?: string): FileInput {
    const resolvedFilename = filename ?? basename(filePath);
    return { path: filePath, filename: resolvedFilename, mimetype };
  },

  fromBuffer(buffer: Buffer, filename: string, mimetype?: string): FileInput {
    return { buffer, filename, mimetype };
  },

  withoutCompression(input: FileInput): FileInput {
    return { ...input, compress: false };
  },

  withExpiration(input: FileInput, expiresAt: Date | string): FileInput {
    return { ...input, expiresAt };
  },

  withMimetype(input: FileInput, mimetype: string): FileInput {
    return { ...input, mimetype };
  },
};

export interface RecipientConfig {
  partyId: string;
  permissions: string[];
  actingFor?: string[];
}

export interface AuthCredentials {
  partyId: string;
  password: string;
}

export interface AuthResponse {
  party: {
    id: string;
    email: string;
    name: string;
    kind: string;
  };
  accessToken: string;
  refreshToken: string;
  expiresIn: number;
}

export interface SystemLimits {
  maxFileSize: number;
  maxFilesPerCapsa: number;
  /** Maximum bytes in a single capsa */
  maxTotalSize: number;
  /** Maximum bytes in one upload request, which may batch several capsas */
  maxRequestSize?: number;
  /** Maximum total bytes of the JSON fields in one upload request */
  maxRequestFieldBytes?: number;
  /** Maximum number of files in one upload request, across all of its capsas */
  maxFilesPerRequest?: number;
  /** Maximum number of days into the future a capsa or file may expire */
  maxExpirationDays?: number;
}

export type { GeneratedKeyBundle } from '../internal/crypto/key-generator.js';
export type { PublicKeyInfo, KeyHistoryEntry, RotateKeyOptions } from '../internal/services/account-service.js';
export type { BuiltCapsa, CapsaUploadData } from '../builder/capsa-builder.js';

export interface CapsaListFilters {
  status?: 'active' | 'expired' | 'soft_deleted';
  createdBy?: string;
  startDate?: string;
  endDate?: string;
  expiringBefore?: string;
  limit?: number;
  after?: string;
  before?: string;
}

export interface CapsaListResponse {
  capsas: CapsaSummary[];
  pagination: CursorPagination;
}

/** Lightweight capsa summary for list responses */
export interface CapsaSummary {
  id: string;
  createdAt: string;
  creator: string;
  status?: CapsaStatus | null;
  expiresAt?: string;
}

export interface CursorPagination {
  limit: number;
  hasMore: boolean;
  nextCursor?: string;
  prevCursor?: string;
}

/** Page-based pagination returned by the audit endpoint */
export interface OffsetPagination {
  page: number | null;
  limit: number | null;
  total: number | null;
  totalPages: number | null;
}

export interface AuditEntry {
  timestamp: string;
  party: string;
  action: AuditAction;
  ipAddress?: string;
  userAgent?: string;
  details?: Record<string, unknown>;
  /**
   * On an entry a delegate wrote: the recipients the action was recorded for. A recipient sees
   * only itself here; the creator and the delegate see the whole list. Empty when a delegate
   * shared by several recipients did not say whom it acted for.
   */
  onBehalfOf?: string[];
  /** True when the delegate declared all its recipients. Shown to the creator and the delegate. */
  onBehalfOfAll?: boolean;
}

/**
 * Whom a delegate acts for in one call: one or more of the recipients it acts for on the capsa,
 * or 'all' of them. Leave it out to let the server record the action for the delegate's only
 * recipient; a delegate shared by several recipients that leaves it out is seen by none of them.
 */
export type OnBehalfOf = readonly string[] | 'all';

export type AuditAction =
  | 'created'
  | 'accessed'
  | 'file_downloaded'
  | 'processed'
  | 'expired'
  | 'soft_deleted'
  | 'hard_deleted'
  | 'webhook.delivered'
  | 'webhook.failed'
  | 'log';

export interface GetAuditEntriesFilters {
  action?: string;
  party?: string;
  page?: number;
  limit?: number;
}

export interface GetAuditEntriesResponse {
  auditEntries: AuditEntry[];
  pagination: OffsetPagination;
}

export interface CreateAuditEntryRequest {
  action: 'log' | 'processed';
  details?: Record<string, unknown>;
  /** For a delegate: whom this entry is for (see OnBehalfOf) */
  onBehalfOf?: OnBehalfOf;
}

export interface CreateAuditEntryResponse {
  success: boolean;
}
