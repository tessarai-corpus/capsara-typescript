/** Gzip compression/decompression applied before encryption. */

import { constants as bufferConstants } from 'buffer';
import * as zlib from 'zlib';
import { promisify } from 'util';

const gzipAsync = promisify(zlib.gzip);

export interface CompressionResult {
  compressedData: Buffer;
  originalSize: number;
  compressedSize: number;
}

/** Compress data using gzip. */
export async function compressData(data: Buffer): Promise<CompressionResult> {
  const originalSize = data.length;
  const compressedData = await gzipAsync(data, {
    level: zlib.constants.Z_DEFAULT_COMPRESSION, // Balance between speed and compression
  });

  return {
    compressedData,
    originalSize,
    compressedSize: compressedData.length,
  };
}

/** Raised for gzip input that is not exactly a run of complete, intact members. */
class GzipFormatError extends Error {}

/** End of a member's header (RFC 1952, section 2.3), or a GzipFormatError. */
function gzipHeaderEnd(data: Buffer, start: number): number {
  if (data.length - start < 10 || data[start] !== 0x1f || data[start + 1] !== 0x8b || data[start + 2] !== 8) {
    throw new GzipFormatError('not a gzip member');
  }
  const flags = data[start + 3]!;
  if ((flags & 0xe0) !== 0) throw new GzipFormatError('reserved gzip flags are set');
  let at = start + 10;
  if ((flags & 4) !== 0) {
    if (at + 2 > data.length) throw new GzipFormatError('truncated gzip header');
    at += 2 + data.readUInt16LE(at);
  }
  for (const nameOrComment of [8, 16]) {
    if ((flags & nameOrComment) === 0) continue;
    const end = at > data.length ? -1 : data.indexOf(0, at);
    if (end < 0) throw new GzipFormatError('truncated gzip header');
    at = end + 1;
  }
  if ((flags & 2) !== 0) {
    at += 2;
    if (at > data.length) throw new GzipFormatError('truncated gzip header');
    if ((zlib.crc32(data.subarray(start, at - 2)) & 0xffff) !== data.readUInt16LE(at - 2)) {
      throw new GzipFormatError('gzip header checksum does not match');
    }
  }
  if (at > data.length) throw new GzipFormatError('truncated gzip header');
  return at;
}

/** Inflates one member's deflate stream, reporting how many input bytes it used. */
function inflateMember(input: Buffer, maxOutputLength: number): Promise<{ output: Buffer; used: number }> {
  return new Promise((resolve, reject) => {
    zlib.inflateRaw(input, { info: true, maxOutputLength }, (error, result) => {
      if (error) {
        reject(error);
        return;
      }
      const { buffer, engine } = result as unknown as { buffer: Buffer; engine: { bytesWritten: number } };
      resolve({ output: buffer, used: engine.bytesWritten });
    });
  });
}

/**
 * Gunzip data: one member, or several written one after the other and read as one stream
 * (RFC 1952, section 2.2). Every byte of the input must belong to a member: bytes after the
 * last member, a member that is cut short and a member whose trailer (the CRC-32 and the length)
 * is incomplete, missing or wrong are all errors, whatever the platform's own gunzip would do
 * with them. With `maxOutputLength`, decompression stops with an error as soon as the output of
 * all the members together would be longer than that many bytes, so a small input can never
 * expand without bound.
 * @throws Error if decompression fails or the output would pass `maxOutputLength`
 */
export async function decompressData(data: Buffer, maxOutputLength?: number): Promise<Buffer> {
  try {
    const outputs: Buffer[] = [];
    let produced = 0;
    let at = 0;
    do {
      const bodyStart = gzipHeaderEnd(data, at);
      const room = maxOutputLength === undefined ? undefined : maxOutputLength - produced;
      // One byte of room more than is left, so output past the limit is seen and refused
      const { output, used } = await inflateMember(
        data.subarray(bodyStart),
        room === undefined ? bufferConstants.MAX_LENGTH : room + 1
      );
      const trailer = bodyStart + used;
      if (trailer + 8 > data.length) throw new GzipFormatError('truncated gzip trailer');
      if (zlib.crc32(output) !== data.readUInt32LE(trailer)) throw new GzipFormatError('gzip checksum does not match');
      if (output.length % 2 ** 32 !== data.readUInt32LE(trailer + 4)) throw new GzipFormatError('gzip length does not match');
      produced += output.length;
      if (maxOutputLength !== undefined && produced > maxOutputLength) {
        throw new GzipFormatError('output is longer than the limit');
      }
      outputs.push(output);
      at = trailer + 8;
    } while (at < data.length);
    return Buffer.concat(outputs, produced);
  } catch (error) {
    throw new Error(`Failed to decompress data: ${error instanceof Error ? error.message : 'Unknown error'}`, { cause: error });
  }
}

/**
 * Files smaller than 150 bytes don't benefit from compression (gzip header overhead breakeven).
 */
export function shouldCompress(size: number): boolean {
  const MIN_COMPRESSION_SIZE = 150; // 150 bytes (gzip header overhead breakeven point)
  return size >= MIN_COMPRESSION_SIZE;
}

/** The bytes to encrypt, and whether they are the gzip of the original. */
export interface BeneficialCompressionResult {
  /** The gzip output when `compressed`, otherwise the original data. */
  data: Buffer;
  /** True when `data` is the gzip of the original, false when it is the original unchanged. */
  compressed: boolean;
}

/**
 * Gzip data of at least the threshold size, keeping the gzip only when it is smaller than the
 * original. Otherwise the original data is returned with `compressed: false`.
 */
export async function compressIfBeneficial(data: Buffer): Promise<BeneficialCompressionResult> {
  if (shouldCompress(data.length)) {
    const { compressedData } = await compressData(data);
    if (compressedData.length < data.length) {
      return { data: compressedData, compressed: true };
    }
  }
  return { data, compressed: false };
}
