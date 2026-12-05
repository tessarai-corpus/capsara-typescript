/**
 * CAPSARA-PQ1 capsa signatures: ML-DSA-87 and ECDSA P-384 with SHA-384 over the
 * UTF-8 bytes of the canonical string. A capsa carries both, and both must verify.
 *
 * The two algorithms sit behind one interface, so the rest of the SDK signs and verifies a
 * capsa in one call and never handles one signature without the other.
 */

import { utf8 } from './bytes.js';
import * as prim from './primitives.js';
import { ALG_ECDSA, ALG_ML_DSA, LEN, type RawPrivate, type RawPublic } from './suite.js';
import type { CapsaSignature } from '../types.js';

/** The two public keys a capsa's signatures are verified with. */
export type SigningKeys = Pick<RawPublic, 'mlDsa' | 'ecdsa'>;

/** One signature algorithm of the suite. */
interface SignatureScheme {
  readonly algorithm: CapsaSignature['algorithm'];
  /** The exact length of a signature in bytes. */
  readonly signatureLength: number;
  sign(privateKeys: RawPrivate, message: Uint8Array): Buffer;
  /** False for any failure, including a library exception. */
  verify(publicKeys: SigningKeys, message: Uint8Array, signature: Uint8Array): boolean;
}

/** Pure ML-DSA-87, hedged, empty context. */
const mlDsa87: SignatureScheme = {
  algorithm: ALG_ML_DSA,
  signatureLength: LEN.mlDsaSignature,
  sign: (privateKeys, message) => prim.mlDsaSign(prim.mlDsaPrivate(privateKeys.mlDsaSeed), message),
  verify: (publicKeys, message, signature) => prim.mlDsaVerify(publicKeys.mlDsa, message, signature),
};

/** ECDSA P-384 with SHA-384, raw r || s of 96 bytes; a high-S value is accepted. */
const ecdsaP384: SignatureScheme = {
  algorithm: ALG_ECDSA,
  signatureLength: LEN.ecdsaSignature,
  sign: (privateKeys, message) => prim.ecdsaSign(prim.p384Private(privateKeys.ecdsaScalar), message),
  verify: (publicKeys, message, signature) => prim.ecdsaVerify(publicKeys.ecdsa, message, signature),
};

/** The suite's signatures, in the order of the `signatures` array. */
const SCHEMES: readonly [SignatureScheme, SignatureScheme] = [mlDsa87, ecdsaP384];

export interface DualVerdict {
  mlDsa87: boolean;
  ecdsaP384: boolean;
  /** The explicit AND of the two. */
  valid: boolean;
}

/**
 * Signs the canonical string with both algorithms. Returns the `signatures` array of a capsa:
 * exactly [ML-DSA-87, ECDSA-P384-SHA384].
 */
export function signCanonicalString(canonicalString: string, privateKeys: RawPrivate): CapsaSignature[] {
  const message = utf8(canonicalString);
  return SCHEMES.map((scheme) => {
    const signature = scheme.sign(privateKeys, message);
    if (signature.length !== scheme.signatureLength) {
      throw new Error(`${scheme.algorithm} signature has an unexpected length`);
    }
    return { algorithm: scheme.algorithm, signature: signature.toString('base64url') };
  });
}

/**
 * Verifies both signatures over a message. Both verifications are always
 * performed, whatever the first one gives; the result is their AND.
 */
export function verifyDual(publicKeys: SigningKeys, message: Uint8Array, signatures: { mlDsa: Uint8Array; ecdsa: Uint8Array }): DualVerdict {
  const given = [signatures.mlDsa, signatures.ecdsa] as const;
  const [mlDsaValid, ecdsaValid] = SCHEMES.map(
    (scheme, index) => given[index]!.length === scheme.signatureLength && scheme.verify(publicKeys, message, given[index]!)
  ) as [boolean, boolean];
  return { mlDsa87: mlDsaValid, ecdsaP384: ecdsaValid, valid: mlDsaValid && ecdsaValid };
}

/** Verifies both signatures over the UTF-8 bytes of a canonical string. */
export function verifyCanonicalString(
  canonicalString: string,
  publicKeys: SigningKeys,
  signatures: { mlDsa: Uint8Array; ecdsa: Uint8Array }
): boolean {
  return verifyDual(publicKeys, utf8(canonicalString), signatures).valid;
}
