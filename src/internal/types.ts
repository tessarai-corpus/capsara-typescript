/** Internal types used by services, builders, and crypto modules. */

/** A party's public key bundle (CAPSARA-PQ1): four raw public keys, base64url-encoded. */
export interface PublicKeyBundle {
  suite: 'CAPSARA-PQ1';
  mlKem1024PublicKey: string;
  ecdhP384PublicKey: string;
  mlDsa87PublicKey: string;
  ecdsaP384PublicKey: string;
}

/**
 * What a returned capsa carries of its creator's key bundle: the two signing keys and the hash
 * of the two encryption keys. It is enough to verify both signatures and to compute the
 * creator's fingerprint.
 */
export interface CreatorSigningKeys {
  mlDsa87PublicKey: string;
  ecdsaP384PublicKey: string;
  /** SHA-256 over the creator's two encryption keys, 64 lowercase hex characters. */
  encryptionKeysHash: string;
}

export interface KeychainEntry {
  party: string;
  /** The wrapped master key (48 bytes, base64url), or "" for a delegated recipient. */
  encryptedKey: string;
  /** The hybrid KEM ciphertext (1665 bytes, base64url), or "" for a delegated recipient. */
  kemCiphertext: string;
  iv: string;
  /** 16 random bytes, base64url; an input of the signed entry digest. */
  salt: string;
  fingerprint: string;
  permissions: string[];
  actingFor?: string[];  // Array of party IDs this delegate represents
}

/** Matches API response. */
export interface EncryptedFile {
  fileId: string;
  encryptedFilename: string;
  filenameIV: string;
  filenameAuthTag: string;
  iv: string;
  authTag: string;
  mimetype: string;
  size: number;
  hash: string;
  hashAlgorithm: string;
  expiresAt?: string; // Optional file-level expiration (ISO 8601 UTC)
  // Compression metadata (set if file was compressed before encryption)
  compressed?: boolean;
  compressionAlgorithm?: 'gzip';
  originalSize?: number;
  /** One-way transform reference (URL or @partyId/id) */
  transform?: string;
}

export interface FileEncryptionResult {
  encryptedData: Buffer;
  iv: string;
  authTag: string;
  hash: string;
  size: number;
  mimetype: string;
  compressed?: boolean;
  compressionAlgorithm?: 'gzip';
  originalSize?: number;
}

export interface CapsaSignature {
  algorithm: 'ML-DSA-87' | 'ECDSA-P384-SHA384';
  signature: string;
}

/**
 * Unencrypted metadata visible to server.
 * Only non-sensitive operational data for routing, display, and search.
 */
export interface CapsaMetadata {
  label?: string;
  relatedPackages?: string[];
  tags?: string[];
  notes?: string;
}

export interface AESEncryptionResult {
  encryptedData: string;
  iv: string;
  authTag: string;
}

export interface MultipartPart {
  name: string;
  content: string | Buffer;
  contentType?: string;
  filename?: string;
}
