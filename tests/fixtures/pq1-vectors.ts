/**
 * Loader for the CAPSARA-PQ1 vector files, shared by every SDK. Each SDK folder holds a
 * byte-identical copy; this one is tests/fixtures/pq1/.
 * @file tests/fixtures/pq1-vectors.ts
 */

import { readFileSync } from 'fs';
import { fileURLToPath } from 'url';
import { CapsaraError } from '../../src/errors/capsara-error.js';
import { SuiteError } from '../../src/internal/crypto/suite.js';

const VECTOR_ROOT = new URL('./pq1/', import.meta.url);

/** Vector members are read loosely: many negative vectors are malformed on purpose. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type Loose = any;

export interface VectorFile {
  kind: string;
  suite: string;
  spec: string;
  vectors: Loose[];
}

/** Reads one vector file, for example `loadVectors('wrap')`. */
export function loadVectors(name: string): VectorFile {
  return JSON.parse(readFileSync(fileURLToPath(new URL(`${name}.json`, VECTOR_ROOT)), 'utf-8')) as VectorFile;
}

/** Reads a blob stored beside the vector files, for example `<vector directory>/file_x.enc`. */
export function loadBlob(relativePath: string): Buffer {
  return readFileSync(fileURLToPath(new URL(relativePath, VECTOR_ROOT)));
}

export function fromHex(hex: string): Buffer {
  return Buffer.from(hex, 'hex');
}

export interface Outcome {
  /** The error code, or null when the operation succeeded. */
  code: string | null;
  /** `details.reason` of the error (BUILD_FAILED, VALIDATION_ERROR, FIELD_TOO_LARGE), when it has one. */
  reason: string | null;
  /** `details` of the error, when it carries an object. */
  details: Record<string, unknown> | null;
  /** The error message, or null when the operation succeeded. */
  message: string | null;
  value: Loose;
}

function outcomeOfError(error: unknown): Outcome {
  if (error instanceof SuiteError) {
    return { code: error.code, reason: null, details: null, message: error.message, value: undefined };
  }
  if (error instanceof CapsaraError) {
    const details = typeof error.details === 'object' && error.details !== null ? (error.details as Record<string, unknown>) : null;
    return { code: error.code, reason: typeof details?.reason === 'string' ? details.reason : null, details, message: error.message, value: undefined };
  }
  throw error;
}

/** Runs an operation and reports the code it stops with: the SDK's error code, or null on success. */
export async function outcomeOf(operation: () => unknown): Promise<Outcome> {
  try {
    return { code: null, reason: null, details: null, message: null, value: await operation() };
  } catch (error) {
    return outcomeOfError(error);
  }
}
