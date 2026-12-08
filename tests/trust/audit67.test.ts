// Audit round 67 (trust): authority to remove and to write conflicting keys comes from the trust
// after the removals, not from the potential trust P. A device X vouched for only through a voucher R
// that a lower rank removed is checkable but not trusted; its `removed: true` writes and the keys it
// writes into other entries carry no authority (P1, P2, P4). A device a non-removed voucher vouches
// for again has its authority back.
import { beforeAll, describe, expect, it } from 'vitest';
import { merge, type Replica } from '../../src/log/index.ts';
import { DEVICE_COLLECTION, computeTrust, deviceStatus } from '../../src/trust/index.ts';
import {
  dev,
  drop,
  emptyOf,
  enter,
  holding,
  known,
  names,
  opts,
  signed,
  writeRaw,
  type Dev,
} from './helpers.ts';

const O = opts();
const VIEWER = 'device-' + 'f'.repeat(32);

async function scribble(
  author: Dev,
  logs: readonly Replica[],
  target: Dev,
  fields: Record<string, unknown>,
): Promise<Replica> {
  const mine = logs.reduce((r, x) => merge(r, x.log).replica, emptyOf(author));
  return signed(writeRaw(mine, DEVICE_COLLECTION, target.id, fields), author);
}

describe('audit 67: a device in P only through a removed voucher carries no authority', () => {
  let a: Dev, r: Dev, d: Dev, x: Dev, other: Dev;
  beforeAll(async () => {
    [a, r, d, x, other] = [
      await dev('A'),
      await dev('R'),
      await dev('D'),
      await dev('X'),
      await dev('Other'),
    ];
  });

  /** A enters R and D (admins), R enters its puppet X as admin. */
  const setup = async (): Promise<{ base: Replica; byR: Replica }> => {
    let base = await enter(a, emptyOf(a), r, 'admin', O);
    base = await enter(a, base, d, 'admin', O);
    const byR = await enter(r, merge(emptyOf(r), base.log).replica, x, 'admin', O);
    return { base, byR };
  };

  const orders = <T>(list: T[]): [string, T[]][] => [
    ['forward', list],
    ['reverse', [...list].reverse()],
  ];

  it('P1: X marks D removed, A removes R: D stays trusted, only R is removed', async () => {
    const { base, byR } = await setup();
    const marks = await scribble(x, [byR], d, { removed: true });
    const byA = await drop(a, base, r, O);
    for (const [label, logs] of orders([base, byR, marks, byA])) {
      const view = holding(VIEWER, ...logs);
      const t = await computeTrust(view, [known(a, 'admin')], O);
      expect(names(t.trusted), label).toEqual(['A', 'D']);
      expect(t.removed, label).toEqual([r.id]);
      const sx = await deviceStatus(view, x.id, { ...O, direct: [known(a, 'admin')] });
      expect(sx.trusted, label).toBe(false);
      expect(sx.checkable, label).toBe(true);
      expect(sx.removed, label).toBe(false);
    }
  });

  it('P4: the same with D met in person (rank 0): D is not removed', async () => {
    const { base, byR } = await setup();
    const marks = await scribble(x, [byR], d, { removed: true });
    const byA = await drop(a, base, r, O);
    for (const [label, logs] of orders([base, byR, marks, byA])) {
      const view = holding(VIEWER, ...logs);
      const t = await computeTrust(view, [known(a, 'admin'), known(d, 'admin')], O);
      expect(names(t.trusted), label).toEqual(['A', 'D']);
      expect(t.removed, label).toEqual([r.id]);
    }
  });

  it('P2: X writes another signing key into D, A removes R: D has no key conflict, stays trusted and checkable', async () => {
    const { base, byR } = await setup();
    const poison = await scribble(x, [byR], d, { sig: other.intro.sig });
    const byA = await drop(a, base, r, O);
    for (const [label, logs] of orders([base, byR, poison, byA])) {
      const view = holding(VIEWER, ...logs);
      const t = await computeTrust(view, [known(a, 'admin')], O);
      expect(names(t.trusted), label).toEqual(['A', 'D']);
      const s = await deviceStatus(view, d.id, { ...O, direct: [known(a, 'admin')] });
      expect(s.trusted, label).toBe(true);
      expect(s.checkable, label).toBe(true);
      expect(s.reasons, label).toEqual([]);
    }
  });

  it('while R is not removed, X is trusted and its removal and its key writes count (unchanged)', async () => {
    const { base, byR } = await setup();
    const marks = await scribble(x, [byR], d, { removed: true });
    const t = await computeTrust(holding(VIEWER, base, byR, marks), [known(a, 'admin')], O);
    expect(names(t.trusted)).toEqual(['A', 'R', 'X']);
    expect(t.removed).toEqual([d.id]);
    const poison = await scribble(x, [byR], d, { sig: other.intro.sig });
    const s = await deviceStatus(holding(VIEWER, base, byR, poison), d.id, {
      ...O,
      direct: [known(a, 'admin')],
    });
    expect(s.reasons).toContain('key-conflict');
  });

  it('a trusted voucher still removes normally: A removes R and D', async () => {
    const { base, byR } = await setup();
    const byA = await drop(a, await drop(a, base, r, O), d, O);
    const t = await computeTrust(holding(VIEWER, byR, byA), [known(a, 'admin')], O);
    expect(names(t.trusted)).toEqual(['A']);
    expect(t.removed).toEqual([d.id, r.id].sort());
  });

  it('X vouched for again by a voucher that was not removed (A) has its authority back', async () => {
    const { base, byR } = await setup();
    const marks = await scribble(x, [byR], d, { removed: true });
    const byA = await enter(a, await drop(a, base, r, O), x, 'admin', O);
    for (const [label, logs] of orders([base, byR, marks, byA])) {
      const view = holding(VIEWER, ...logs);
      const t = await computeTrust(view, [known(a, 'admin')], O);
      expect(names(t.trusted), label).toEqual(['A', 'X']);
      expect(t.removed, label).toEqual([d.id, r.id].sort());
    }
    const poison = await scribble(x, [byR], d, { sig: other.intro.sig });
    const view = holding(VIEWER, base, byR, poison, byA);
    const s = await deviceStatus(view, d.id, { ...O, direct: [known(a, 'admin')] });
    expect(s.reasons).toContain('key-conflict');
  });
});
