/** Byte and encoding helpers of CAPSARA-PQ1. Composition only, no primitives. */

export function concat(...parts: Uint8Array[]): Buffer {
  return Buffer.concat(parts);
}

/** HEX(x): lowercase, two characters per byte. */
export function hex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('hex');
}

/** Strict lowercase hex decode. Throws on anything else. */
export function unhex(text: string): Buffer {
  if (typeof text !== 'string' || !/^(?:[0-9a-f]{2})*$/.test(text)) {
    throw new Error('not lowercase hex');
  }
  return Buffer.from(text, 'hex');
}

/** UTF8(s). */
export function utf8(text: string): Buffer {
  return Buffer.from(text, 'utf8');
}

/** B64U(x): RFC 4648 section 5, no padding. */
export function b64u(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64url');
}

function b64uDecode(text: unknown): Buffer | null {
  if (typeof text !== 'string') return null;
  if (!/^[A-Za-z0-9_-]*$/.test(text)) return null;
  if (text.length % 4 === 1) return null;
  const bytes = Buffer.from(text, 'base64url');
  // Mandatory re-encode comparison: unused trailing bits must be zero
  if (bytes.toString('base64url') !== text) return null;
  return bytes;
}

/**
 * Strict base64url decode: alphabet, length not 1 mod 4, exact decoded length and
 * the re-encode comparison. Returns null when the text is not acceptable.
 */
export function b64uStrict(text: unknown, requiredLength: number): Buffer | null {
  const bytes = b64uDecode(text);
  return bytes !== null && bytes.length === requiredLength ? bytes : null;
}

/** Strict base64url decode of a value of at least `minimumLength` bytes, or null. */
export function b64uStrictAny(text: unknown, minimumLength = 0): Buffer | null {
  const bytes = b64uDecode(text);
  return bytes !== null && bytes.length >= minimumLength ? bytes : null;
}

/** U8(n): 1 byte. */
export function u8(n: number): Buffer {
  if (!Number.isInteger(n) || n < 0 || n > 0xff) throw new Error('U8 out of range');
  return Buffer.from([n]);
}

/** U16(n): 2 bytes big-endian. */
export function u16(n: number): Buffer {
  if (!Number.isInteger(n) || n < 0 || n > 0xffff) throw new Error('U16 out of range');
  const out = Buffer.alloc(2);
  out.writeUInt16BE(n, 0);
  return out;
}

/** U64(n): 8 bytes big-endian. `n` is a non-negative safe integer. */
export function u64(n: number): Buffer {
  if (!Number.isSafeInteger(n) || n < 0) throw new Error('U64 out of range');
  const out = Buffer.alloc(8);
  out.writeBigUInt64BE(BigInt(n), 0);
  return out;
}

/** LP16(x) = U16(len(x)) || x. */
export function lp16(bytes: Uint8Array): Buffer {
  return concat(u16(bytes.length), bytes);
}

/**
 * LIST(items): count, then each item length-prefixed, in ascending order of the
 * items' UTF-8 bytes compared as unsigned values.
 */
export function list(items: readonly string[]): Buffer {
  const encoded = items.map((item) => utf8(item)).sort((a, b) => Buffer.compare(a, b));
  return concat(u16(encoded.length), ...encoded.map((item) => lp16(item)));
}

export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  return Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;
}

/** Overwrites secret bytes that are no longer needed. */
export function zero(...buffers: Array<Uint8Array | null | undefined>): void {
  for (const buffer of buffers) {
    buffer?.fill(0);
  }
}
