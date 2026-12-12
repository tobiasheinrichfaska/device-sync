// Audit 75 (post), F1: receipt laundering. A device that may write the receipt collection plants ids
// into a record named after the acknowledging device (`office`, `office~1`). `writeReceiptRecord` must
// not carry those ids forward into the office's own signed write, and `receiptsOf` counts a field only
// in its author's own records, so the planted ids never become receipts of the accepted device.
import { describe, expect, it } from 'vitest';
import { emptyReplica, merge, write, type Replica } from '../../src/log/index.ts';
import {
  EMPTY_MAILBOX,
  RECEIPT_COLLECTION,
  addEnvelopes,
  applyReceipts,
  receiptsOf,
  writeReceiptRecord,
} from '../../src/post/index.ts';
import { fake as fakeEnvelope } from './helpers.ts';

const TODAY = '2026-11-10';
const id = (n: number): string =>
  Buffer.from(Uint8Array.from({ length: 16 }, () => n)).toString('base64url');

function plant(base: Replica, record: string, ids: string[]): Replica {
  const out = write(merge(emptyReplica('planter'), base.log).replica, RECEIPT_COLLECTION, record, {
    [TODAY]: ids,
  });
  if (!out.ok) throw new Error(out.reason);
  return merge(base, out.replica.log).replica;
}

const office = (by: string): boolean => by === 'office';

describe('F1: planted ids are not laundered into the acknowledging device’s receipt', () => {
  it('the office’s next write replaces the planted value and signs only its own ids', () => {
    const victim = fakeEnvelope(TODAY, 1);
    const taken = fakeEnvelope(TODAY, 2);
    let r = plant(emptyReplica('office'), 'office', [victim.id]);
    r = plant(r, 'office~1', [id(7)]);
    const out = writeReceiptRecord(r, [{ id: taken.id, day: taken.day }], TODAY, { time: 5 });
    if (!out.ok) throw new Error(out.reason);
    const field = out.replica.collections[RECEIPT_COLLECTION]?.office?.fields[TODAY];
    expect(field?.device).toBe('office');
    expect(field?.value).toEqual([taken.id]);
    // the office's own signed changes never name the planted ids
    const own = out.replica.log.filter((c) => c.device === 'office');
    expect(JSON.stringify(own)).not.toContain(victim.id);
    expect(JSON.stringify(own)).not.toContain(id(7));
    const receipts = receiptsOf(out.replica, { mayAcknowledge: office });
    expect(receipts).toEqual([{ by: 'office', ids: [taken.id] }]);
    // the envelope the office never took stays with the carrier
    const box = addEnvelopes('demo', EMPTY_MAILBOX, [victim, taken], TODAY);
    if (!box.ok) throw new Error(box.reason);
    expect(applyReceipts('demo', box.mailbox, receipts, office, TODAY)).toMatchObject({
      ok: true,
      dropped: 1,
    });
  });

  it('a field written into another device’s record is no receipt of its author either', () => {
    const r = plant(emptyReplica('office'), 'office', [id(3)]);
    expect(receiptsOf(r)).toEqual([]);
    // in its own record it is a receipt of the planter
    expect(receiptsOf(plant(emptyReplica('office'), 'planter', [id(3)]))).toEqual([
      { by: 'planter', ids: [id(3)] },
    ]);
  });
});
