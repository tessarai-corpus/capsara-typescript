/** CAPSARA-PQ1 key bundles: generation, the private bundle text, validation and fingerprints. */

import { zero } from './bytes.js';
import * as prim from './primitives.js';
import {
  SuiteError,
  fingerprintOf,
  parsePrivateBundle,
  privateBundleText,
  publicBundleOf,
  validatePublicBundle,
  type RawPrivate,
  type RawPublic,
} from './suite.js';
import type { PublicKeyBundle } from '../types.js';

export interface GeneratedKeyBundle {
  /** The public key bundle to register with addPublicKey(). */
  publicKeyBundle: PublicKeyBundle;
  /**
   * The private key bundle text: the value setPrivateKey() takes. It is plaintext secret
   * material; storing it securely is the application's responsibility.
   */
  privateKeyBundle: string;
  /** Fingerprint of the public key bundle, 64 lowercase hex characters. */
  publicKeyFingerprint: string;
  suite: 'CAPSARA-PQ1';
}

/**
 * Generate a key bundle: an ML-KEM-1024 seed and an ML-DSA-87 seed from the
 * CSPRNG, and two independent P-384 key pairs from the library's key generation. Every key is
 * generated for this bundle and must be used nowhere else.
 */
export function generateKeyBundleSync(): GeneratedKeyBundle {
  const ecdh = prim.p384Generate();
  let ecdsa = prim.p384Generate();
  // The two P-384 keys of a bundle must differ; two fresh scalars are equal only if the CSPRNG failed
  while (ecdsa.scalar.equals(ecdh.scalar)) {
    ecdsa = prim.p384Generate();
  }
  const keys: RawPrivate = {
    mlKemSeed: prim.randomBytes(64),
    ecdhScalar: ecdh.scalar,
    mlDsaSeed: prim.randomBytes(32),
    ecdsaScalar: ecdsa.scalar,
  };
  try {
    const publicKeys: RawPublic = {
      mlKem: prim.mlKemPublicRaw(prim.mlKemPrivate(keys.mlKemSeed)),
      ecdh: ecdh.publicKey,
      mlDsa: prim.mlDsaPublicRaw(prim.mlDsaPrivate(keys.mlDsaSeed)),
      ecdsa: ecdsa.publicKey,
    };
    const publicKeyFingerprint = fingerprintOf(publicKeys);
    return {
      publicKeyBundle: publicBundleOf(publicKeys),
      privateKeyBundle: privateBundleText(keys, publicKeyFingerprint),
      publicKeyFingerprint,
      suite: 'CAPSARA-PQ1',
    };
  } finally {
    zero(keys.mlKemSeed, keys.ecdhScalar, keys.mlDsaSeed, keys.ecdsaScalar);
  }
}

/** Generate a key bundle. See {@link generateKeyBundleSync}. */
export function generateKeyBundle(): Promise<GeneratedKeyBundle> {
  try {
    return Promise.resolve(generateKeyBundleSync());
  } catch (error) {
    return Promise.reject(error instanceof Error ? error : new Error(String(error)));
  }
}

/**
 * Validates a public key bundle and returns its fingerprint, computed
 * from the bundle and never taken from a record.
 * @throws SuiteError INVALID_PUBLIC_KEY
 */
export function calculateKeyFingerprint(publicKeyBundle: unknown): string {
  return fingerprintOf(validatePublicBundle(publicKeyBundle));
}

/**
 * A validated public key bundle with its fingerprint. When `statedFingerprint` is given it must
 * be the computed one.
 * @throws SuiteError INVALID_PUBLIC_KEY, then FINGERPRINT_MISMATCH
 */
export function checkPublicKeyBundle(publicKeyBundle: unknown, statedFingerprint?: string): { keys: RawPublic; fingerprint: string } {
  const keys = validatePublicBundle(publicKeyBundle);
  const fingerprint = fingerprintOf(keys);
  if (statedFingerprint !== undefined && statedFingerprint !== fingerprint) {
    throw new SuiteError('FINGERPRINT_MISMATCH', 'stated fingerprint is not the computed one');
  }
  return { keys, fingerprint };
}

/**
 * A private key bundle that has been validated and loaded. It holds the
 * decoded seeds and scalars only, never the text it was loaded from, so that
 * zeroPrivateKeyBundle() leaves no copy behind.
 */
export interface LoadedPrivateKeyBundle {
  readonly keys: RawPrivate;
  /** The public keys the private values derive. */
  readonly publicKeys: RawPublic;
  /** The fingerprint of the derived public bundle. */
  readonly fingerprint: string;
}

/**
 * Loads a private key bundle from its text.
 * @throws SuiteError INVALID_PRIVATE_KEY
 */
export function loadPrivateKeyBundle(text: unknown): LoadedPrivateKeyBundle {
  const parsed = parsePrivateBundle(text);
  return { keys: parsed.keys, publicKeys: parsed.publicKeys, fingerprint: parsed.fingerprint };
}

/** Overwrites the seeds and scalars of a loaded private key bundle. It cannot be used afterwards. */
export function zeroPrivateKeyBundle(bundle: LoadedPrivateKeyBundle): void {
  zero(bundle.keys.mlKemSeed, bundle.keys.ecdhScalar, bundle.keys.mlDsaSeed, bundle.keys.ecdsaScalar);
}

/** Fingerprint of the public bundle a private bundle text derives. */
export function calculatePrivateKeyFingerprint(privateKeyBundle: string): string {
  const loaded = loadPrivateKeyBundle(privateKeyBundle);
  zeroPrivateKeyBundle(loaded);
  return loaded.fingerprint;
}
