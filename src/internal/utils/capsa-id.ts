/** Checks for the capsa and file IDs a caller passes in. */

import { CapsaraError } from '../../errors/capsara-error.js';
import { RE } from '../crypto/suite.js';

/** Message of the `VALIDATION_ERROR` for a capsa ID that is not one. */
export const INVALID_CAPSA_ID_MESSAGE = 'Invalid capsa ID: expected "capsa_" followed by 22 URL-safe characters.';

/**
 * Refuses a capsa ID that does not match the ID pattern, before it is placed in a URL path: a
 * value with "/", "?", "#" or ".." would otherwise address another route.
 * @throws CapsaraError (VALIDATION_ERROR)
 */
export function assertCapsaId(capsaId: unknown): asserts capsaId is string {
  if (typeof capsaId !== 'string' || !RE.capsaId.test(capsaId)) {
    throw new CapsaraError(INVALID_CAPSA_ID_MESSAGE, 'VALIDATION_ERROR', 0);
  }
}

/** Message of the `VALIDATION_ERROR` for a file ID that is not one. */
export const INVALID_FILE_ID_MESSAGE = 'Invalid file ID: expected "file_" followed by URL-safe characters and ".enc", at most 100 characters.';

/**
 * Refuses a file ID that does not match the ID pattern, before it is placed in
 * a URL path, for the same reason as a capsa ID.
 * @throws CapsaraError (VALIDATION_ERROR)
 */
export function assertFileId(fileId: unknown): asserts fileId is string {
  if (typeof fileId !== 'string' || fileId.length > 100 || !RE.fileId.test(fileId)) {
    throw new CapsaraError(INVALID_FILE_ID_MESSAGE, 'VALIDATION_ERROR', 0);
  }
}
