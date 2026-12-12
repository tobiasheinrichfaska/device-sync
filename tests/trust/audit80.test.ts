// Audit round 80 (log): a verified erased change that waits for its deletion must be visible to the key
// source while `settle` decides who can be checked. Cycle without it (real trust layer, `deviceKeySource`,
// the app allows final deletions): A adds B; B writes a note (B#1) and adds C (B#2); C deletes the note
// for good (C#1), so B#1 reaches a receiver as an erased change. The receiver knows B's key, but B#2 is
// held behind the gap B#1, B#1 waits for its deletion C#1, and C#1 waits for C's key, which only B#2 gives.
import { beforeAll, describe, expect, it } from 'vitest';
import {
  merge,
  readChanges,
  receiveJudged,
  remove,
  startSession,
  write,
  type Change,
  type JudgeOptions,
  type Replica,
} from '../../src/log/index.ts';
import {
  addDevice,
  deviceKeySource,
  deviceNeverErase,
  vouchRoles,
  type KnownDevice,
} from '../../src/trust/index.ts';
import { APP, SET, dev, emptyOf, known, ok, opts, signed, type Dev } from './helpers.ts';

const O = opts(vouchRoles(['admin']));
let a: Dev, b: Dev, c: Dev, r: Dev;
let direct: KnownDevice[];
let aLog: Replica;
let cFull: Replica;

const judge = (me: Dev): JudgeOptions => ({
  appId: APP,
  dataSet: SET,
  ownDevice: me.id,
  neverErase: deviceNeverErase(),
  allowFinalDelete: () => true,
  keys: deviceKeySource({ ...O, direct }),
});

beforeAll(async () => {
  [a, b, c, r] = [await dev('A'), await dev('B'), await dev('C'), await dev('R')];
  direct = [known(a, 'admin')];
  const ra = await signed(ok(addDevice(emptyOf(a), O, b.intro, 'admin', { time: 1 })), a);
  aLog = ra;
  let rb = merge(emptyOf(b), ra.log).replica;
  const w = write(rb, 'notes', 'n1', { text: 'x' }, { time: 2 });
  if (!w.ok) throw new Error(w.reason);
  rb = await signed(w.replica, b); // B#1
  rb = await signed(ok(addDevice(rb, O, c.intro, 'member', { time: 3 })), b); // B#2
  let rc = merge(emptyOf(c), rb.log).replica;
  const d = remove(rc, 'notes', 'n1', { time: 4 });
  if (!d.ok) throw new Error(d.reason);
  cFull = await signed(d.replica, c); // C#1
});

const own = (log: readonly Change[], d: Dev) => log.filter((x) => x.device === d.id);

describe('an erased change waiting for its deletion does not hide the key that deletion needs', () => {
  it('readChanges takes B#1 (erased), B#2 and C#1 in one batch', async () => {
    const batch = [...own(cFull.log, b), ...own(cFull.log, c)];
    expect(batch.some((x) => x.kind === 'redacted')).toBe(true);
    const start = merge(emptyOf(r), aLog.log).replica;
    const res = await readChanges(start, batch, judge(r));
    expect(res.rejected).toBe(0);
    expect(res.pending).toEqual([]);
    expect(res.accepted).toHaveLength(batch.length);
  });

  it('full sessions end with R holding B#1, B#2 and C#1', async () => {
    let x = merge(emptyOf(r), aLog.log).replica;
    let y = cFull;
    let sx = startSession(x);
    let sy = startSession(y);
    x = sx.replica;
    y = sy.replica;
    let sessX = sx.session;
    let sessY = sy.session;
    let outX: unknown[] = sx.send.map((m) => JSON.parse(JSON.stringify(m)));
    let outY: unknown[] = sy.send.map((m) => JSON.parse(JSON.stringify(m)));
    for (let i = 0; i < 20 && (outX.length > 0 || outY.length > 0); i += 1) {
      const toY = outX.splice(0);
      const toX = outY.splice(0);
      for (const m of toY) {
        const s = await receiveJudged(sessY, y, m, judge(c));
        sessY = s.session;
        y = s.replica;
        outY.push(...s.send.map((q) => JSON.parse(JSON.stringify(q))));
      }
      for (const m of toX) {
        const s = await receiveJudged(sessX, x, m, judge(r));
        sessX = s.session;
        x = s.replica;
        outX.push(...s.send.map((q) => JSON.parse(JSON.stringify(q))));
      }
    }
    expect(sessX.refusal).toBeUndefined();
    expect(x.vector[c.id]).toBe(1);
    expect(x.vector[b.id]).toBe(2);
    expect(own(x.log, b)).toHaveLength(2);
    expect(own(x.log, c)).toHaveLength(1);
  });
});
