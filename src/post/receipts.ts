import { allowsOnly } from '../core/hook.ts';
// The record of receipts: how an office-like device tells the carriers of the mailbox which envelopes
// it has taken in, so they drop them (`applyReceipts`). The record lives in the app's own data (a
// collection of a data set that the carriers hold), one record per writing device, one field per
// DAY of the carried window with the ids of that day. Days that left the window are cleared (null),
// so the record stays small. Which devices may acknowledge is the app's decision (`mayAcknowledge`),
// and the author of a receipt is the device that signed the write of its field, never a name inside
// the data.
import { dayNumber, isDay } from '../core/day.ts';
import { readBytes } from '../core/secure.ts';
import {
  resolveLimits,
  write,
  type Origin,
  type ParseOptions,
  type Replica,
  type WriteResult,
} from '../log/index.ts';
import { FUTURE_DAYS, resolvePostLimits, type PostLimits } from './limits.ts';
import type { Receipt } from './mailbox.ts';

/** The default collection name of the record. */
export const RECEIPT_COLLECTION = 'receipt';

const isId = (value: unknown): value is string =>
  typeof value === 'string' && readBytes(value, 16, 16) !== undefined;

/** Whether an envelope of `day` is still carried on `today` (the window of the mailbox). */
export function inWindow(day: string, today: string, limits?: Partial<PostLimits>): boolean {
  const age = dayNumber(today) - dayNumber(day);
  return Number.isFinite(age) && age < resolvePostLimits(limits).postDays && age >= -FUTURE_DAYS;
}

export interface ReceiptOptions {
  /** The collection of the record (default `RECEIPT_COLLECTION`). */
  readonly collection?: string;
  readonly limits?: Partial<PostLimits>;
  /**
   * `receiptsOf` only: which devices' receipts are wanted. It is asked once per author BEFORE the
   * `maxReceipts` cut, so a device the app does not accept (a junk writer with a low id) cannot crowd
   * accepted receipts out. A throwing predicate counts as "no". Without it every author counts.
   */
  readonly mayAcknowledge?: (by: string) => boolean;
}

/** Whether `record` is one of `device`'s receipt records: `device` itself or `device~k` (k = 1, 2, ...). */
const ownRecord = (record: string, device: string): boolean =>
  record === device ||
  (record.startsWith(`${device}~`) && /^[1-9][0-9]{0,5}$/.test(record.slice(device.length + 1)));

/** The id of the `k`-th record of a device's receipts: the first is the device itself, then `device~1`, ... */
const recordOf = (device: string, k: number): string => (k === 0 ? device : `${device}~${k}`);

/**
 * This device's receipt for the envelopes it took in (`taken`: id and day of each) as a write into its
 * own records: one field per day of the window with the sorted ids of that day, days that left the
 * window cleared (null). One field of the log holds at most `perDay` ids (200 with the default limits),
 * so a day with more ids continues in the same field of the next record (`device~1`, ...): up to
 * `maxReceiptIds` ids a day (400 by default) in all, spread over `ceil(maxReceiptIds / perDay)` records.
 * Ids of earlier writes are kept (a receipt only grows, nothing flaps); new ids are added in sorted
 * order until the day holds `maxReceiptIds`, the rest of that day is not acknowledged (the carriers
 * keep those envelopes until they expire). Nothing is written when the records already stand so
 * (`{ ok: true, replica, written: false }`); ones of days outside the window are not kept.
 */
export function writeReceiptRecord(
  replica: Replica,
  taken: readonly { readonly id: string; readonly day: string }[],
  today: string,
  origin: Origin = {},
  options: ReceiptOptions & ParseOptions = {},
): WriteResult & { readonly written?: boolean } {
  if (!isDay(today)) return { ok: false, reason: 'invalid-name' };
  // `device~k` names the overflow records: a device whose own id has a `~` could collide with another
  // device's overflow record, so it cannot keep receipts.
  if (replica.device.includes('~')) return { ok: false, reason: 'invalid-name' };
  const lim = resolvePostLimits(options.limits);
  const collection = options.collection ?? RECEIPT_COLLECTION;
  // what one field of the log may hold: an id is 22 characters plus quotes and a comma
  const log = resolveLimits(options.limits as never);
  const perDay = Math.max(
    1,
    Math.min(lim.maxReceiptIds, log.maxEntries, Math.floor((log.maxValueChars - 2) / 26)),
  );
  const parts = Math.max(1, Math.ceil(lim.maxReceiptIds / perDay));
  const capacity = Math.min(lim.maxReceiptIds, parts * perDay);
  const records = Array.from(
    { length: parts },
    (_, k) => replica.collections[collection]?.[recordOf(replica.device, k)],
  );
  // Only what THIS device signed is carried forward (audit 75): a field whose newest write is another
  // device's (ids planted into a record named after this device) counts as empty, and this write
  // replaces it. Otherwise the planted ids would be signed again here and count as this device's.
  const ownField = (k: number, day: string) => {
    const field = records[k]?.fields[day];
    return field?.device === replica.device ? field : undefined;
  };
  const oldPart = (day: string, k: number): readonly string[] => {
    const value = ownField(k, day)?.value;
    return Array.isArray(value) ? (value as unknown[]).filter(isId) : [];
  };
  const headIs = (day: string, k: number, chunk: readonly string[]): boolean => {
    const field = records[k]?.fields[day];
    if (field === undefined) return chunk.length === 0;
    return (
      field.device === replica.device && JSON.stringify(oldPart(day, k)) === JSON.stringify(chunk)
    );
  };
  const old = (day: string): string[] =>
    records.flatMap((_, k) => oldPart(day, k)).filter((x, i, all) => all.indexOf(x) === i);
  const fresh = new Map<string, Set<string>>();
  for (const { id, day } of taken) {
    if (!isId(id) || !isDay(day) || !inWindow(day, today, lim)) continue;
    if (!fresh.has(day)) fresh.set(day, new Set());
    fresh.get(day)?.add(id);
  }
  const fields: Record<string, unknown>[] = records.map(() => ({}));
  const fieldsOf = (k: number): Record<string, unknown> => fields[k] ?? {};
  for (const [day, ids] of fresh) {
    const kept = old(day);
    const have = new Set(kept);
    const added = [...ids].filter((x) => !have.has(x)).sort();
    const all = [...kept, ...added.slice(0, Math.max(0, capacity - kept.length))];
    for (let k = 0; k < parts; k++) {
      const chunk = all.slice(k * perDay, (k + 1) * perDay).sort();
      // written when the head is not exactly this device's chunk (another device's head is replaced,
      // an empty overflow part only where something stands in it)
      if (!headIs(day, k, chunk) && (chunk.length > 0 || k === 0 || records[k]?.fields[day]))
        (fields[k] as Record<string, unknown>)[day] = chunk;
    }
  }
  records.forEach((record, k) => {
    for (const [name, field] of Object.entries(record?.fields ?? {})) {
      if (
        !fresh.has(name) &&
        field.device === replica.device &&
        field.value !== null &&
        (!isDay(name) || !inWindow(name, today, lim))
      ) {
        (fields[k] as Record<string, unknown>)[name] = null;
      }
    }
  });
  let next = replica;
  let written = false;
  for (let k = 0; k < parts; k++) {
    if (Object.keys(fieldsOf(k)).length === 0) continue;
    const out = write(next, collection, recordOf(replica.device, k), fieldsOf(k), origin, options);
    if (!out.ok) return out;
    next = out.replica;
    written = true;
  }
  return written
    ? { ok: true, replica: next, written: true }
    : { ok: true, replica, written: false };
}

/**
 * Every receipt the replica holds, in the shape `applyReceipts` takes: `by` is the device that wrote
 * the field (the author of the signed change, never a name read from the data), `ids` the ids of the
 * fields it wrote. Records that were finally deleted, fields that are not a day, and values that are
 * not a list of ids count for nothing. At most `maxReceipts` receipts of at most `maxReceiptIds` ids
 * (the rest is left out; the next step brings it again). Sorted, so the answer does not depend on
 * the order of the log. With `options.mayAcknowledge` only the authors it accepts are read, and the cut
 * is made after that.
 */
export function receiptsOf(replica: Replica, options: ReceiptOptions = {}): Receipt[] {
  const lim = resolvePostLimits(options.limits);
  const records = replica.collections[options.collection ?? RECEIPT_COLLECTION] ?? {};
  const byAuthor = new Map<string, Set<string>>();
  for (const [recordId, record] of Object.entries(records)) {
    if (record.deleted) continue;
    for (const [name, field] of Object.entries(record.fields)) {
      if (!isDay(name) || !Array.isArray(field.value)) continue;
      // An id with `~` cannot be a writer of receipt records (see `writeReceiptRecord`): ignored.
      if (field.device.includes('~')) continue;
      // Only a device's own records (`device`, `device~k`) hold its receipts (audit 75): what a device
      // wrote into a record named after another device is not a receipt of anybody.
      if (!ownRecord(recordId, field.device)) continue;
      const set = byAuthor.get(field.device) ?? new Set<string>();
      for (const id of field.value as unknown[]) if (isId(id)) set.add(id);
      byAuthor.set(field.device, set);
    }
  }
  const out: Receipt[] = [];
  const accepts = (by: string): boolean => {
    if (!options.mayAcknowledge) return true;
    return allowsOnly(() => options.mayAcknowledge?.(by));
  };
  for (const [by, ids] of [...byAuthor].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
    if (!accepts(by)) continue;
    const list = [...ids].sort();
    for (let i = 0; i < list.length && out.length < lim.maxReceipts; i += lim.maxReceiptIds) {
      out.push({ by, ids: list.slice(i, i + lim.maxReceiptIds) });
    }
  }
  return out;
}
