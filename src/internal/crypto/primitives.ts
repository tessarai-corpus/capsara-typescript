/**
 * The only file that touches cryptographic primitives. Every primitive is node:crypto
 * (Node 24.15 or later): AES-256-GCM, SHA-256, SHA3-256, HKDF, HMAC, ML-KEM-1024, ML-DSA-87 and
 * P-384. Nothing here implements an algorithm: each function is one library call.
 *
 * The ML-KEM, ML-DSA and raw-key calls go through a narrow local interface, so the SDK compiles
 * against any @types/node 24 release.
 */

import * as crypto from 'crypto';
import type { AESEncryptionResult } from '../types.js';

type KeyObject = crypto.KeyObject;

interface PqCrypto {
  createPrivateKey(input: Record<string, unknown>): KeyObject;
  createPublicKey(input: KeyObject | Record<string, unknown>): KeyObject;
  encapsulate(key: KeyObject): { ciphertext: Uint8Array; sharedKey: Uint8Array };
  decapsulate(key: KeyObject, ciphertext: Uint8Array): Uint8Array;
  sign(algorithm: string | null, data: Uint8Array, key: KeyObject | Record<string, unknown>): Uint8Array;
  verify(
    algorithm: string | null,
    data: Uint8Array,
    key: KeyObject | Record<string, unknown>,
    signature: Uint8Array
  ): boolean;
  diffieHellman(options: { privateKey: KeyObject; publicKey: KeyObject }): Uint8Array;
}

interface RawExport {
  export(options: Record<string, unknown>): Buffer | { d?: unknown };
}

const pq = crypto as unknown as PqCrypto;

function exportRaw(key: KeyObject, options: Record<string, unknown>): Buffer {
  return Buffer.from((key as unknown as RawExport).export(options) as Buffer);
}

const EC = { asymmetricKeyType: 'ec', namedCurve: 'secp384r1' } as const;

export type PrivateKeyHandle = KeyObject;

// ---- random ---------------------------------------------------------------------------------

export function randomBytes(length: number): Buffer {
  return crypto.randomBytes(length);
}

/** Generate a 256-bit AES master key. */
export function generateMasterKey(): Buffer {
  return crypto.randomBytes(32);
}

/** A fresh 96-bit AES-GCM initialization vector. */
export function generateIvBytes(): Buffer {
  return crypto.randomBytes(12);
}

/** A fresh 96-bit AES-GCM initialization vector, base64url-encoded. */
export function generateIV(): string {
  return generateIvBytes().toString('base64url');
}

// ---- hashes, KDF, MAC -----------------------------------------------------------------------

export function sha256(data: Uint8Array): Buffer {
  return crypto.createHash('sha256').update(data).digest();
}

export function sha3_256(data: Uint8Array): Buffer {
  return crypto.createHash('sha3-256').update(data).digest();
}

/** Compute SHA-256 hash, returned as lowercase hex. */
export function computeHash(data: Uint8Array): string {
  return sha256(data).toString('hex');
}

/** HKDF-SHA-256, RFC 5869 extract-then-expand. */
export function hkdfSha256(ikm: Uint8Array, salt: Uint8Array, info: Uint8Array, length: number): Buffer {
  return Buffer.from(crypto.hkdfSync('sha256', ikm, salt, info, length));
}

export function hmacSha256(key: Uint8Array, data: Uint8Array): Buffer {
  return crypto.createHmac('sha256', key).update(data).digest();
}

/** Constant-time comparison of two byte strings. */
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

// ---- AES-256-GCM ----------------------------------------------------------------------------

export interface AeadResult {
  ciphertext: Buffer;
  tag: Buffer;
}

/** AES-256-GCM, 12-byte IV, 16-byte tag. `aad` null means no associated data. */
export function aesGcmEncrypt(key: Uint8Array, iv: Uint8Array, aad: Uint8Array | null, plaintext: Uint8Array): AeadResult {
  if (key.length !== 32) {
    throw new Error(`Invalid key length: expected 32 bytes (AES-256), got ${key.length} bytes`);
  }
  if (iv.length !== 12) {
    throw new Error('Invalid IV: must be 12 bytes');
  }
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
  if (aad !== null) cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return { ciphertext, tag: cipher.getAuthTag() };
}

/** Returns null on a tag failure or a key, IV or tag of the wrong length. */
export function aesGcmDecrypt(
  key: Uint8Array,
  iv: Uint8Array,
  aad: Uint8Array | null,
  ciphertext: Uint8Array,
  tag: Uint8Array
): Buffer | null {
  if (key.length !== 32 || iv.length !== 12 || tag.length !== 16) return null;
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
    if (aad !== null) decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    return null;
  }
}

/**
 * Encrypt content with AES-256-GCM under the master key, returning raw Buffers.
 * @param iv - The 12-byte IV to use; a fresh random one when omitted
 * @throws Error if key is not 32 bytes
 */
export function encryptAESRaw(
  data: Buffer,
  key: Buffer,
  iv: Buffer = generateIvBytes()
): { encryptedData: Buffer; iv: Buffer; authTag: Buffer } {
  const { ciphertext, tag } = aesGcmEncrypt(key, iv, null, data);
  return { encryptedData: ciphertext, iv, authTag: tag };
}

/**
 * Encrypt content with AES-256-GCM under the master key, base64url-encoded.
 * @param iv - The 12-byte IV to use; a fresh random one when omitted
 * @throws Error if key is not 32 bytes
 */
export function encryptAES(data: Buffer, key: Buffer, iv?: Buffer): AESEncryptionResult {
  const raw = encryptAESRaw(data, key, iv);
  return {
    encryptedData: raw.encryptedData.toString('base64url'),
    iv: raw.iv.toString('base64url'),
    authTag: raw.authTag.toString('base64url'),
  };
}

/**
 * Decrypt content with AES-256-GCM using raw Buffer inputs.
 * @throws Error if a length is wrong or authentication fails
 */
export function decryptAESRaw(encryptedData: Buffer, key: Buffer, iv: Buffer, authTag: Buffer): Buffer {
  if (key.length !== 32) {
    throw new Error(`Invalid key length: expected 32 bytes (AES-256), got ${key.length} bytes`);
  }
  if (iv.length !== 12) {
    throw new Error('Invalid IV: must be 12 bytes');
  }
  if (authTag.length !== 16) {
    throw new Error('Invalid auth tag: must be 16 bytes');
  }
  const plaintext = aesGcmDecrypt(key, iv, null, encryptedData, authTag);
  if (plaintext === null) {
    // Generic error message to avoid leaking information
    throw new Error('AES-GCM decryption failed: authentication failed or corrupted ciphertext');
  }
  return plaintext;
}

// ---- ML-KEM-1024 ----------------------------------------------------------------------------

/** Private key from the 64-byte seed d || z. */
export function mlKemPrivate(seed: Uint8Array): PrivateKeyHandle {
  if (seed.length !== 64) throw new Error('ML-KEM-1024 seed must be 64 bytes');
  return pq.createPrivateKey({ key: Buffer.from(seed), format: 'raw-seed', asymmetricKeyType: 'ml-kem-1024' });
}

export function mlKemPublicRaw(privateKey: PrivateKeyHandle): Buffer {
  return exportRaw(pq.createPublicKey(privateKey), { format: 'raw-public' });
}

/** Import of a raw public key. Node applies the FIPS 203 encapsulation key check here and throws. */
export function mlKemPublicImport(publicKey: Uint8Array): KeyObject {
  return pq.createPublicKey({ key: Buffer.from(publicKey), format: 'raw-public', asymmetricKeyType: 'ml-kem-1024' });
}

/** ML-KEM-1024.Encaps with the library's fresh randomness. */
export function mlKemEncapsulate(publicKey: Uint8Array): { ciphertext: Buffer; sharedSecret: Buffer } {
  const result = pq.encapsulate(mlKemPublicImport(publicKey));
  return { ciphertext: Buffer.from(result.ciphertext), sharedSecret: Buffer.from(result.sharedKey) };
}

export function mlKemDecapsulate(privateKey: PrivateKeyHandle, ciphertext: Uint8Array): Buffer {
  return Buffer.from(pq.decapsulate(privateKey, Buffer.from(ciphertext)));
}

// ---- ML-DSA-87 ------------------------------------------------------------------------------

/** Private key from the 32-byte seed. */
export function mlDsaPrivate(seed: Uint8Array): PrivateKeyHandle {
  if (seed.length !== 32) throw new Error('ML-DSA-87 seed must be 32 bytes');
  return pq.createPrivateKey({ key: Buffer.from(seed), format: 'raw-seed', asymmetricKeyType: 'ml-dsa-87' });
}

export function mlDsaPublicRaw(privateKey: PrivateKeyHandle): Buffer {
  return exportRaw(pq.createPublicKey(privateKey), { format: 'raw-public' });
}

/** Pure ML-DSA-87, empty context, hedged. */
export function mlDsaSign(privateKey: PrivateKeyHandle, message: Uint8Array): Buffer {
  return Buffer.from(pq.sign(null, Buffer.from(message), privateKey));
}

/** A library exception counts as false. */
export function mlDsaVerify(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  try {
    const key = pq.createPublicKey({ key: Buffer.from(publicKey), format: 'raw-public', asymmetricKeyType: 'ml-dsa-87' });
    return pq.verify(null, Buffer.from(message), key, Buffer.from(signature)) === true;
  } catch {
    return false;
  }
}

// ---- P-384 ----------------------------------------------------------------------------------

/** Private key from a 48-byte scalar. Node does not range-check it; callers do (suite.ts). */
export function p384Private(scalar: Uint8Array): PrivateKeyHandle {
  if (scalar.length !== 48) throw new Error('P-384 scalar must be 48 bytes');
  return pq.createPrivateKey({ key: Buffer.from(scalar), format: 'raw-private', ...EC });
}

/** SEC 1 uncompressed public key (97 bytes) of a private key. */
export function p384PublicRaw(privateKey: PrivateKeyHandle): Buffer {
  return exportRaw(pq.createPublicKey(privateKey), { format: 'raw-public', type: 'uncompressed' });
}

/**
 * The library's point decoder. It does NOT reject every bad encoding (compressed points and the
 * one-byte infinity pass), so callers apply the length and 0x04 check first.
 */
export function p384PublicImport(publicKey: Uint8Array): KeyObject {
  return pq.createPublicKey({ key: Buffer.from(publicKey), format: 'raw-public', ...EC });
}

/** The library's P-384 key generation: the private key handle, its scalar and its public point. */
export function p384Generate(): { privateKey: PrivateKeyHandle; scalar: Buffer; publicKey: Buffer } {
  const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
  const jwk = pair.privateKey.export({ format: 'jwk' });
  const scalar = typeof jwk.d === 'string' ? Buffer.from(jwk.d, 'base64url') : Buffer.alloc(0);
  if (scalar.length !== 48) {
    throw new Error('P-384 key generation did not give a 48-byte scalar');
  }
  return {
    privateKey: pair.privateKey,
    scalar,
    publicKey: exportRaw(pair.publicKey, { format: 'raw-public', type: 'uncompressed' }),
  };
}

/** ECDH: the shared point's x-coordinate, as the library returns it. */
export function p384Ecdh(privateKey: PrivateKeyHandle, peerPublicKey: Uint8Array): Buffer {
  return Buffer.from(pq.diffieHellman({ privateKey, publicKey: p384PublicImport(peerPublicKey) }));
}

/** ECDSA P-384 with SHA-384, raw r || s (96 bytes). */
export function ecdsaSign(privateKey: PrivateKeyHandle, message: Uint8Array): Buffer {
  return Buffer.from(pq.sign('sha384', Buffer.from(message), { key: privateKey, dsaEncoding: 'ieee-p1363' }));
}

/** Verifies a raw r || s signature. A library exception counts as false. */
export function ecdsaVerify(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  try {
    const key = { key: p384PublicImport(publicKey), dsaEncoding: 'ieee-p1363' };
    return pq.verify('sha384', Buffer.from(message), key, Buffer.from(signature)) === true;
  } catch {
    return false;
  }
}
