// Audit round 81 (trust): a relay id may change (re-enrolment at the relay), keys never do. Only the
// newest relay id of each voucher counts; vouchers conflict when their newest ids differ.
import { beforeAll, describe, expect, it } from 'vitest';
import { merge } from '../../src/log/index.ts';
import { addDevice, computeTrust, deviceStatus } from '../../src/trust/index.ts';
import { dev, emptyOf, known, ok, opts, prng, signed, type Dev } from './helpers.ts';

const O = opts();
let a: Dev, a2: Dev, x: Dev;
let direct: ReturnType<typeof known>[];

beforeAll(async () => {
  [a, a2, x] = [await dev('A'), await dev('A2'), await dev('X')];
  direct = [known(a, 'admin'), known(a2, 'admin')];
});

const enrol = async (
  who: Dev,
  from: Awaited<ReturnType<typeof signed>>,
  relayId: string,
  t: number,
) => signed(ok(addDevice(from, O, x.intro, 'member', { time: t }, { relayId })), who);

describe('relay ids change, keys do not', () => {
  it('one voucher changing the id: the new id wins, no conflict', async () => {
    let r = await enrol(a, emptyOf(a), 'relay-1', 1);
    r = await enrol(a, r, 'relay-2', 2);
    const t = await computeTrust(r, direct, O);
    const e = t.trusted.find((d) => d.device === x.id);
    expect(e?.relayId).toBe('relay-2');
    expect(t.reasons.get(x.id) ?? []).not.toContain('relay-conflict');
    const s = await deviceStatus(r, x.id, { ...O, direct });
    expect(s.trusted).toBe(true);
    expect(s.reasons).toEqual([]);
  });

  it('two vouchers with different newest ids still conflict; equal newest ids do not', async () => {
    let ra = await enrol(a, emptyOf(a), 'relay-1', 1);
    ra = await enrol(a, ra, 'relay-2', 3);
    const rb = await enrol(a2, emptyOf(a2), 'relay-3', 2);
    const viewer = merge(merge(emptyOf('V'), ra.log).replica, rb.log).replica;
    const t = await computeTrust(viewer, direct, O);
    expect(t.trusted.find((d) => d.device === x.id)).toBeDefined();
    expect(t.trusted.find((d) => d.device === x.id)?.relayId).toBeUndefined();
    expect(t.reasons.get(x.id)).toContain('relay-conflict');

    const rc = await enrol(a2, emptyOf(a2), 'relay-2', 2);
    const ok2 = merge(merge(emptyOf('V'), ra.log).replica, rc.log).replica;
    const t2 = await computeTrust(ok2, direct, O);
    expect(t2.trusted.find((d) => d.device === x.id)?.relayId).toBe('relay-2');
    expect(t2.reasons.get(x.id) ?? []).not.toContain('relay-conflict');
  });

  it('is independent of the order the logs and changes arrive in', async () => {
    let ra = await enrol(a, emptyOf(a), 'relay-1', 1);
    ra = await enrol(a, ra, 'relay-2', 3);
    const rb = await enrol(a2, emptyOf(a2), 'relay-3', 2);
    const all = [...ra.log, ...rb.log];
    const rnd = prng(81);
    let seen: string | undefined;
    for (let i = 0; i < 20; i++) {
      const order = [...all].sort(() => rnd() - 0.5);
      let v = emptyOf('V');
      for (const c of order) v = merge(v, [c]).replica;
      v = merge(v, all).replica;
      const t = await computeTrust(v, direct, O);
      const line = JSON.stringify([
        t.trusted.map((d) => [d.device, d.relayId ?? null]),
        [...t.reasons],
      ]);
      seen ??= line;
      expect(line).toBe(seen);
    }
  });
});
