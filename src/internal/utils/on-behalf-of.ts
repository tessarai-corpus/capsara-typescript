/** Whom a delegate acts for in one call, checked and put into a request. */

import { CapsaraError } from '../../errors/capsara-error.js';
import type { OnBehalfOf } from '../../types/index.js';
import { RE } from '../crypto/suite.js';

/** Message of the `VALIDATION_ERROR` for an onBehalfOf value that cannot be sent. */
export const INVALID_ON_BEHALF_OF_MESSAGE =
  "onBehalfOf must be 'all' or a list of one or more distinct party IDs.";

/** The most party IDs one onBehalfOf list may hold, as many as a delegate entry's actingFor. */
const MAX_ON_BEHALF_OF = 100;

/**
 * Refuses an onBehalfOf value before any request: an empty list, a value that is not a party ID,
 * a party named twice, or more than 100 parties. The server checks each party against the
 * delegate's own recipients.
 * @throws CapsaraError (VALIDATION_ERROR)
 */
export function assertOnBehalfOf(value: OnBehalfOf | undefined): void {
  if (value === undefined || value === 'all') return;
  const valid =
    Array.isArray(value) &&
    value.length > 0 &&
    value.length <= MAX_ON_BEHALF_OF &&
    value.every((partyId) => typeof partyId === 'string' && RE.partyId.test(partyId)) &&
    new Set(value).size === value.length;
  if (!valid) {
    throw new CapsaraError(INVALID_ON_BEHALF_OF_MESSAGE, 'VALIDATION_ERROR', 0);
  }
}

/** The query string for a GET request: repeated `onBehalfOf`, or `onBehalfOfAll=true`. Empty when not given. */
export function onBehalfOfQuery(value: OnBehalfOf | undefined): string {
  if (value === undefined) return '';
  // Party IDs are checked before this is built and hold only URL-safe characters
  if (value === 'all') return '?onBehalfOfAll=true';
  return `?${value.map((partyId) => `onBehalfOf=${encodeURIComponent(partyId)}`).join('&')}`;
}

/** The members to add to a request body: `onBehalfOf` or `onBehalfOfAll`. Empty when not given. */
export function onBehalfOfBody(value: OnBehalfOf | undefined): { onBehalfOf?: string[]; onBehalfOfAll?: true } {
  if (value === undefined) return {};
  return value === 'all' ? { onBehalfOfAll: true } : { onBehalfOf: [...value] };
}

/**
 * Whom the server recorded a delegate's open for, from the `onBehalfOf` member of its response:
 * the party IDs, or an empty list when it recorded none. Undefined when the member is absent (the
 * caller is not a delegate). Null when the member is not a list of party IDs, which is not a
 * response the server sends.
 */
export function recordedOnBehalfOf(stated: unknown): string[] | undefined | null {
  if (stated === undefined) return undefined;
  if (!Array.isArray(stated) || !stated.every((partyId) => typeof partyId === 'string' && RE.partyId.test(partyId))) return null;
  return [...(stated as string[])];
}

/** A key that tells two onBehalfOf values apart, for requests that are shared while in flight. */
export function onBehalfOfKey(value: OnBehalfOf | undefined): string {
  if (value === undefined) return '';
  return value === 'all' ? '*all' : value.join(',');
}
