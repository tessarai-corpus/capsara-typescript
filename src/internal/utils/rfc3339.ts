/**
 * RFC 3339 date-times, the one date form the SDKs accept and the server checks: a full date, `T`,
 * hours, minutes and seconds, an optional fraction, and an explicit UTC offset (`Z` or `+hh:mm` /
 * `-hh:mm`). Nothing else: no date-only forms, no missing seconds, no local time, no lowercase
 * `t`/`z`, no surrounding whitespace. The same rule, vectors and message are in every SDK.
 */

// ASCII digits only ([0-9], never \d): on some platforms \d matches every Unicode decimal digit
const RFC3339 = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]+))?(Z|[+-][0-9]{2}:[0-9]{2})$/;

/** The sentence every date error ends with; shared text in the parity fixture. */
export const RFC3339_RULE =
  'Use an RFC 3339 date-time with seconds and an explicit UTC offset (Z or +hh:mm/-hh:mm), for example 2030-01-01T00:00:00.000Z.';

/** Days in `month` (1-12) of `year`: day 0 of the following month is the last day of this one. */
function daysInMonth(year: number, month: number): number {
  const date = new Date(0);
  date.setUTCFullYear(year, month, 0);
  return date.getUTCDate();
}

/**
 * Milliseconds since the epoch of an RFC 3339 date-time, or `undefined` when `text` is not one or
 * a field is out of range (month 13, February 30, hour 24, second 60, offset 24:00). Fractions
 * beyond milliseconds are truncated.
 */
export function parseRfc3339Ms(text: string): number | undefined {
  const match = RFC3339.exec(text);
  if (!match) {
    return undefined;
  }
  const field = (index: number): number => Number(match[index]);
  const [year, month, day, hour, minute, second] = [1, 2, 3, 4, 5, 6].map(field);
  const zone = match[8] ?? '';
  const fraction = match[7];
  if (
    year === undefined || month === undefined || day === undefined ||
    hour === undefined || minute === undefined || second === undefined ||
    month < 1 || month > 12 || day < 1 || day > daysInMonth(year, month) ||
    hour > 23 || minute > 59 || second > 59
  ) {
    return undefined;
  }
  const millis = fraction === undefined ? 0 : Number(`${fraction}00`.slice(0, 3));

  let offsetMs = 0;
  if (zone !== 'Z') {
    const sign = zone.startsWith('-') ? -1 : 1;
    const zoneHour = Number(zone.slice(1, 3));
    const zoneMinute = Number(zone.slice(4, 6));
    if (zoneHour > 23 || zoneMinute > 59) {
      return undefined;
    }
    offsetMs = sign * (zoneHour * 3_600_000 + zoneMinute * 60_000);
  }

  const date = new Date(0);
  date.setUTCFullYear(year, month - 1, day);
  date.setUTCHours(hour, minute, second, millis);
  return date.getTime() - offsetMs;
}
