const ISO = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(\.\d{1,6})?(Z|[+-]\d{2}:[0-5]\d)$/;

/**
 * Strict RFC 3339 timestamp with an explicit offset; undefined when absent or malformed. Impossible calendar dates,
 * hour 24, leap seconds and the "unknown offset" `-00:00` are rejected rather than silently rolled over.
 */
export function parseTimestamp(value: unknown): Date | undefined {
  if (typeof value !== 'string') return undefined;
  const m = ISO.exec(value);
  if (!m || m[8] === '-00:00') return undefined;
  const [year, month, day, hour, minute, second] = m.slice(1, 7).map(Number) as [number, number, number, number, number, number];
  const daysInMonth = new Date(Date.UTC(year, month, 0)).getUTCDate();
  if (year < 1 || month < 1 || month > 12 || day < 1 || day > daysInMonth || hour > 23 || minute > 59 || second > 59) return undefined;
  const offset = m[8] === 'Z' ? 0 : (m[8]!.startsWith('-') ? -1 : 1) * (Number(m[8]!.slice(1, 3)) * 60 + Number(m[8]!.slice(4, 6)));
  if (Math.abs(offset) > 14 * 60) return undefined;
  const date = new Date(Date.UTC(2000, month - 1, day, hour, minute, second, Number((m[7] ?? '.0').slice(1, 4).padEnd(3, '0'))));
  date.setUTCFullYear(year); // Date.UTC maps years 0-99 to 1900-1999
  const ms = date.getTime() - offset * 60_000;
  return Number.isNaN(ms) ? undefined : new Date(ms);
}
