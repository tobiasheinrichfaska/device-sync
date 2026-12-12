// Which envelopes an exchange offers when it may offer only some (not exported from the package index).
import type { Envelope } from '../core/envelope.ts';
import { prioritisedDays } from './mailbox.ts';

/** The `cap` envelopes of highest trimming priority (current days first), in ascending day order. */
export function prioritisedEnvelopes(
  items: readonly Envelope[],
  cap: number,
  today: string,
): Envelope[] {
  const days = prioritisedDays([...new Set(items.map((e) => e.day))], today);
  const rank = new Map(days.map((d, i) => [d, i]));
  return [...items]
    .map((e, i) => ({ e, i }))
    .sort((x, y) => (rank.get(x.e.day) as number) - (rank.get(y.e.day) as number) || y.i - x.i)
    .slice(0, cap)
    .sort((x, y) => (x.e.day < y.e.day ? -1 : x.e.day > y.e.day ? 1 : x.i - y.i))
    .map((x) => x.e);
}
