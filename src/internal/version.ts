/** SDK version information, read from the package manifest. */

import { createRequire } from 'module';
import { CapsaraError } from '../errors/capsara-error.js';

const packageManifest = createRequire(import.meta.url)('../../package.json') as { version: string };

export const SDK_VERSION: string = packageManifest.version;

export const SDK_NAME = 'Capsara-SDK-typescript';

/** The operating system family every SDK names: `Windows`, `Linux`, `macOS`, or `unknown` for anything else. */
function osName(platform: string): string {
  switch (platform) {
    case 'win32':
      return 'Windows';
    case 'linux':
      return 'Linux';
    case 'darwin':
      return 'macOS';
    default:
      return 'unknown';
  }
}

/** A runtime token without the characters the User-Agent shape reserves. */
function runtimeToken(value: string): string {
  const cleaned = value.replace(/[;()\r\n]/g, '_').trim();
  return cleaned === '' ? 'unknown' : cleaned;
}

/** Default User-Agent: `Capsara-SDK-typescript/<version> (Node.js <node version>; <os>)`, the same shape in every SDK. */
export const DEFAULT_USER_AGENT = `${SDK_NAME}/${SDK_VERSION} (Node.js ${runtimeToken(process.version)}; ${osName(process.platform)})`;

/**
 * Message of the `VALIDATION_ERROR` for a User-Agent the SDK will not send; the same text in every SDK.
 */
export const INVALID_USER_AGENT_MESSAGE =
  'The user agent must contain only printable ASCII characters (0x20-0x7E); control characters and non-ASCII characters cannot be sent in a header.';

/** Anything outside printable ASCII: a control character (including CR, LF, HTAB, DEL) or a non-ASCII character. */
const UNSENDABLE_CHARACTER = /[^\x20-\x7e]/;

/**
 * Refuses a whole User-Agent the HTTP stack could refuse or that could inject a header, so the
 * check happens once at client construction and never at request time.
 * @param userAgent - The complete header value the client would send.
 * @throws CapsaraError `VALIDATION_ERROR` (status 0) when it holds a character outside printable ASCII.
 */
export function assertValidUserAgent(userAgent: string): void {
  if (UNSENDABLE_CHARACTER.test(userAgent)) {
    throw new CapsaraError(INVALID_USER_AGENT_MESSAGE, 'VALIDATION_ERROR', 0);
  }
}

/**
 * Refuses a custom User-Agent suffix by checking the whole User-Agent it would produce.
 * @param customAgent - The suffix the caller configured, if any.
 * @throws CapsaraError `VALIDATION_ERROR` (status 0), see {@link assertValidUserAgent}.
 */
export function assertValidUserAgentSuffix(customAgent?: string): void {
  assertValidUserAgent(buildUserAgent(customAgent));
}

export function buildUserAgent(customAgent?: string): string {
  if (customAgent) {
    return `${DEFAULT_USER_AGENT} ${customAgent}`;
  }
  return DEFAULT_USER_AGENT;
}
