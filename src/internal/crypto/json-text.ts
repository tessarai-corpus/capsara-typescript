/**
 * JSON text checks: a member name that appears twice in one object, and a
 * member name or string value that holds an unpaired surrogate. `JSON.parse` silently keeps one
 * of two duplicate members, so the text is scanned before it is parsed.
 */

import { TextDecoder } from 'util';

/** Member names and array indexes from the root of the text to an object. */
export type JsonPath = Array<string | number>;

/**
 * The text has more arrays and objects open at once than MAX_JSON_DEPTH. Such text is treated as
 * not being JSON at all, the same as text with a syntax error, so that every implementation
 * draws the line at the same depth whatever its own parser allows.
 */
export class JsonTooDeepError extends SyntaxError {
  constructor() {
    super(`JSON text is nested deeper than ${MAX_JSON_DEPTH} levels`);
    this.name = 'JsonTooDeepError';
  }
}

/**
 * A number token whose value is outside the binary64 range (`1e400`). `JSON.parse` returns
 * Infinity for it, so a text that holds one parses without a syntax error; it is not JSON, and
 * is treated like a syntax error in the same pass, so a duplicate member name earlier in the
 * text is never reported.
 */
export class JsonNumberRangeError extends SyntaxError {
  constructor() {
    super('JSON text holds a number outside the binary64 range');
    this.name = 'JsonNumberRangeError';
  }
}

/** Whether a string holds a surrogate code unit that is not half of a correctly ordered pair. */
export function hasUnpairedSurrogate(text: string): boolean {
  return UNPAIRED_SURROGATE.test(text);
}

/** A lone surrogate: with the `u` flag a well-formed pair is one code point and does not match. */
const UNPAIRED_SURROGATE = /\p{Surrogate}/u;

/**
 * The most arrays and objects that may be open at once: text with exactly this many is accepted,
 * text that opens one more is not JSON. A capsa, a key bundle and every response the SDK parses
 * nest a handful of levels. The limit also means the scanner can never run out of stack and
 * let unscanned text through to the parser.
 */
export const MAX_JSON_DEPTH = 64;

const WHITESPACE = ' \t\n\r';
const VALUE_END = ',]} \t\n\r';

/** A fault in a member of JSON text: which kind, and the path of the object that holds it. */
export interface MemberFault {
  kind: 'duplicate' | 'surrogate';
  path: JsonPath;
}

/**
 * The path of the object that holds the first member fault in JSON text, or null.
 * @throws JsonTooDeepError when the text nests deeper than MAX_JSON_DEPTH
 */
export function duplicateMemberPath(text: string): JsonPath | null {
  return firstMemberFault(text)?.path ?? null;
}

/**
 * Scans JSON text for a member name that appears twice in one object and for a member name or
 * string value that holds an unpaired surrogate. Returns the first fault met reading left to
 * right (for a duplicate, where its second occurrence starts) with the path of the object that
 * holds it, or null when there is none or the scanner meets a syntax error (the parser then
 * reports that). Names are compared after unescaping. This is a scanner, not a parser: it
 * builds no values.
 * @throws JsonTooDeepError when the text nests deeper than MAX_JSON_DEPTH
 * @throws JsonNumberRangeError when a number token is outside the binary64 range
 */
export function firstMemberFault(text: string): MemberFault | null {
  let at = 0;
  let found: MemberFault | null = null;
  const fail = (): never => {
    throw new SyntaxError('not JSON');
  };
  const skip = (): void => {
    while (at < text.length && WHITESPACE.includes(text.charAt(at))) at++;
  };
  /** Reads one string token. `holder` is the object the string belongs to. */
  const readString = (holder: JsonPath): string => {
    if (text.charAt(at) !== '"') fail();
    const start = at;
    at++;
    while (at < text.length && text.charAt(at) !== '"') {
      if (text.charAt(at) === '\\') at++;
      at++;
    }
    if (at >= text.length) fail();
    at++;
    // The string as the parser reads it, so "a" and "a" are the same name
    const decoded = JSON.parse(text.slice(start, at)) as string;
    if (found === null && UNPAIRED_SURROGATE.test(decoded)) found = { kind: 'surrogate', path: [...holder] };
    return decoded;
  };
  const readValue = (path: JsonPath, holder: JsonPath): void => {
    skip();
    const first = text.charAt(at);
    if ((first === '{' || first === '[') && path.length >= MAX_JSON_DEPTH) {
      throw new JsonTooDeepError();
    }
    if (first === '{') {
      at++;
      const seen = new Set<string>();
      skip();
      if (text.charAt(at) === '}') {
        at++;
        return;
      }
      for (;;) {
        skip();
        const name = readString(path);
        if (found === null && seen.has(name)) found = { kind: 'duplicate', path: [...path] };
        seen.add(name);
        skip();
        if (text.charAt(at) !== ':') fail();
        at++;
        readValue([...path, name], path);
        skip();
        const next = text.charAt(at);
        at++;
        if (next === '}') return;
        if (next !== ',') fail();
      }
    }
    if (first === '[') {
      at++;
      skip();
      if (text.charAt(at) === ']') {
        at++;
        return;
      }
      for (let index = 0; ; index++) {
        readValue([...path, index], holder);
        skip();
        const next = text.charAt(at);
        at++;
        if (next === ']') return;
        if (next !== ',') fail();
      }
    }
    if (first === '"') {
      readString(holder);
      return;
    }
    const start = at;
    while (at < text.length && !VALUE_END.includes(text.charAt(at))) at++;
    if (at === start) fail();
    // A number token that rounds to infinity is not JSON; one that underflows reads as zero
    const token = text.slice(start, at);
    const lead = token.charAt(0);
    if ((lead === '-' || (lead >= '0' && lead <= '9')) && !Number.isFinite(Number(token))) {
      throw new JsonNumberRangeError();
    }
  };
  try {
    readValue([], []);
  } catch (error) {
    // Text that is too deep is not JSON, whatever faults come before the point it goes too deep
    if (error instanceof JsonTooDeepError || error instanceof JsonNumberRangeError) throw error;
    if (error instanceof SyntaxError) return null;
    throw error;
  }
  return found;
}

/** Decodes bytes as UTF-8, or returns null when they are not valid UTF-8. */
export function decodeUtf8Strict(bytes: Uint8Array): string | null {
  try {
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return null;
  }
}
