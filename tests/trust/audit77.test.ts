// Audit 77 (trust): the removal notice carries what the derivation counts as an edge of the vouching
// graph, not only the writes whose value it accepts: the target's own writes into the entries of
// devices in the proof chain, and the newest write per writer and identity field even when its value is
// refused. The receiver is the target holding its own writes (as a real device does), so these extra
// writes are belt and braces: no schedule was found where the notice fails without them (1500 seeds
// tried), and the judge ignores the receiver's own writes in a notice. A differential test: for every device `computeTrust` lists as removed, the notice made from
// the same replica is judged `selfRemoved` by that device holding its own writes.
import { describe, expect, it } from 'vitest';
import { merge, mergeSparse, type Replica } from '../../src/log/index.ts';
import {
  computeTrust,
  judgeRemovalNotice,
  removalNotice,
  renameDevice,
  setDevicePrivate,
  vouchRoles,
} from '../../src/trust/index.ts';
import { dev, drop, emptyOf, enter, known, opts, prng, signed, type Dev } from './helpers.ts';

const O = opts(vouchRoles(['admin']));

/** What device `x` holds: its own writes (sparse) on top of the state it had when it was entered. */
const receiverOf = (x: Dev, joined: Replica, all: Replica): Replica =>
  mergeSparse(
    merge(emptyOf(x), joined.log).replica,
    all.log.filter((c) => c.device === x.id),
  );

describe('audit 77: the notice proves every removal the derivation counts', () => {
  it('A enters T, T enters R, A renames R, R removes T: the notice proves it to T', async () => {
    for (const how of ['rename', 'private'] as const) {
      const [a, t, r] = [await dev('A'), await dev('T'), await dev('R')];
      let ra = await enter(a, emptyOf(a), t, 'admin', O);
      const atJoin = ra;
      // T enters R from its own replica (T's write into R's entry)
      const rt = await enter(t, merge(emptyOf(t), ra.log).replica, r, 'admin', O);
      ra = merge(ra, rt.log).replica;
      const made =
        how === 'rename'
          ? renameDevice(ra, O, r.id, 'Renamed', { time: 5 })
          : setDevicePrivate(ra, O, r.id, true, { time: 5 });
      if (!made.ok) throw new Error(made.reason);
      ra = await signed(made.replica, a);
      const rr = await drop(r, merge(emptyOf(r), ra.log).replica, t, O);
      const all = merge(ra, rr.log).replica;
      expect((await computeTrust(all, [], O)).removed).toEqual([t.id]);
      const out = removalNotice(all, t.id, O);
      expect(out.ok).toBe(true);
      if (!out.ok) return;
      const v = await judgeRemovalNotice(
        receiverOf(t, atJoin, all),
        [known(a, 'admin')],
        out.changes,
        O,
      );
      expect(v, how).toEqual({ selfRemoved: true, reason: 'removed' });
    }
  }, 60_000);

  it('seeded schedules with renames, privacy flags and removals: every removed device is told', async () => {
    let removedSeen = 0;
    let throughTarget = 0;
    for (let seed = 1; seed <= 150; seed += 1) {
      const rnd = prng(seed * 7919);
      const n = 4 + Math.floor(rnd() * 4);
      const devs: Dev[] = [];
      for (let i = 0; i < n; i += 1) devs.push(await dev(`S${seed}-${i}`));
      const founder = devs[0] as Dev;
      let all = emptyOf(founder);
      const joined = new Map<string, Replica>();
      const admins: Dev[] = [founder];
      const members: Dev[] = [founder];
      const pick = <T>(list: readonly T[]): T => list[Math.floor(rnd() * list.length)] as T;
      const act = async (by: Dev, step: (mine: Replica) => Replica | undefined) => {
        const mine = merge(emptyOf(by), all.log).replica;
        const next = step(mine);
        if (next) all = merge(all, (await signed(next, by)).log).replica;
      };
      let time = 1;
      for (const who of devs.slice(1)) {
        const by = pick(admins);
        const role = rnd() < 0.6 ? 'admin' : 'member';
        const mine = merge(emptyOf(by), all.log).replica;
        const next = await enter(by, mine, who, role, O);
        all = merge(all, next.log).replica;
        joined.set(who.id, all);
        members.push(who);
        if (role === 'admin') admins.push(who);
        // some noise after each entry: renames and flags of random entries by random members
        for (let k = Math.floor(rnd() * 3); k > 0; k -= 1) {
          const by2 = pick(members);
          const of = pick(members);
          time += 1;
          await act(by2, (m) => {
            const r =
              rnd() < 0.5
                ? renameDevice(m, O, of.id, `n${time}`, { time })
                : setDevicePrivate(m, O, of.id, rnd() < 0.5, { time });
            return r.ok ? r.replica : undefined;
          });
        }
      }
      for (let k = 1 + Math.floor(rnd() * 3); k > 0; k -= 1) {
        const by = pick(admins);
        const victim = pick(devs.slice(1));
        if (victim.id === by.id) continue;
        await act(by, (m) => {
          const r = renameDevice(m, O, victim.id, `last${k}`, { time: 99 });
          return r.ok ? r.replica : undefined;
        });
        const mine = merge(emptyOf(by), all.log).replica;
        all = merge(all, (await drop(by, mine, victim, O)).log).replica;
      }
      const removed = (await computeTrust(all, [], O)).removed;
      for (const id of removed) {
        const target = devs.find((d) => d.id === id) as Dev;
        const out = removalNotice(all, id, O);
        expect(out.ok, `seed ${seed} notice`).toBe(true);
        // a target that removed somebody itself sees that removal at rank 0 in its own view (a mutual
        // removal is decided per viewer by design, `tests/trust/round4.test.ts` F6): not a notice question
        if (all.log.some((c) => c.device === id && c.fields?.removed === true)) continue;
        if (!out.ok) continue;
        removedSeen += 1;
        if (all.log.some((c) => c.device === id && c.id !== id && c.kind === 'set'))
          throughTarget += 1;
        const v = await judgeRemovalNotice(
          receiverOf(target, joined.get(id) as Replica, all),
          [known(founder, 'admin')],
          out.changes,
          O,
        );
        expect(v, `seed ${seed} ${target.name}`).toEqual({ selfRemoved: true, reason: 'removed' });
      }
    }
    expect(removedSeen).toBeGreaterThan(60);
    expect(throughTarget).toBeGreaterThan(5);
  }, 240_000);
});
