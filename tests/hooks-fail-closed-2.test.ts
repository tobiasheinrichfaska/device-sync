// More hooks that gate a decision answer exactly `true` or refuse: `roleCounts`, the review's `select`,
// the packet reader's `expectSnapshot` and `deviceId` predicate. Same bad-answer matrix as
// `hooks-fail-closed.test.ts`; nothing throws and no rejection is left unhandled.
import { describe, expect, it } from 'vitest';
import {
  approveAll,
  emptyReplica,
  merge,
  missingFor,
  reviewRequests,
  write,
} from '../src/log/index.ts';
import type { Replica, ReviewConfig } from '../src/log/index.ts';
import { readPacket } from '../src/sync/wire.ts';
import { addDevice, computeTrust, vouchRoles } from '../src/trust/index.ts';
import { REFUSING, unhandled } from './hook-matrix.ts';
import { APP, dev, emptyOf, holding, known, ok, opts, signed } from './trust/helpers.ts';

describe('roleCounts', () => {
  it('a role counts only on true', async () => {
    const a = await dev('A');
    const c = await dev('C');
    const d = await dev('D');
    const O = opts();
    const ra = await signed(ok(addDevice(emptyOf(a), O, c.intro, 'member', {})), a);
    const roleOf = async (hook: (role: string) => unknown) => {
      const o = opts(vouchRoles(['admin']), { roleCounts: hook as never });
      const list = (await computeTrust(holding(d, ra), [known(a, 'admin')], o)).trusted;
      return list.find((e) => e.name === 'C')?.role;
    };
    expect(await roleOf(() => true)).toBe('member');
    for (const [name, hook] of REFUSING) {
      const seen = await unhandled(async () => {
        expect(await roleOf(hook), name).toBeUndefined();
      });
      expect(seen, name).toEqual([]);
    }
  });
});

describe('approveAll select', () => {
  it('takes a request only on true', async () => {
    const config = { isApprover: (d: string) => d === 'b1' } as unknown as ReviewConfig;
    const l = (write(emptyReplica('l1'), 'plan', 'x', { f: 1 }) as { replica: Replica }).replica;
    const r = merge(emptyReplica('b1'), missingFor(l, {})).replica;
    const open = reviewRequests(r, config);
    expect(open.length).toBe(1);
    expect(approveAll(r, open, config, { select: () => true }).approved).toBe(1);
    for (const [name, hook] of REFUSING) {
      const seen = await unhandled(() => {
        const out = approveAll(r, open, config, { select: hook as never });
        expect(out.approved, name).toBe(0);
      });
      expect(seen, name).toEqual([]);
    }
  });
});

describe('readPacket hooks', () => {
  const bytes = new TextEncoder().encode(
    `{"m":"${APP}-sync:2","r":"0123456789abcdef","s":"main","snap":{"bogus":1}}`,
  );
  it('expectSnapshot: only true waits for the snapshot, anything else is stale', async () => {
    for (const [name, hook] of REFUSING) {
      const seen = await unhandled(() => {
        const p = readPacket(APP, bytes, {}, undefined, hook as never);
        expect(p?.kind, name).toBe('stale-snapshot');
      });
      expect(seen, name).toEqual([]);
    }
    expect(readPacket(APP, bytes, {}, undefined, () => true)).toBeUndefined();
  });
  it('deviceId: only true accepts a device named in a behind packet', async () => {
    const behind = new TextEncoder().encode(
      `{"m":"${APP}-sync:2","r":"0123456789abcdef","s":"main","behind":["dev-a"]}`,
    );
    expect(readPacket(APP, behind, { deviceId: () => true })?.kind).toBe('behind');
    for (const [name, hook] of REFUSING) {
      const seen = await unhandled(() => {
        expect(readPacket(APP, behind, { deviceId: hook as never }), name).toBeUndefined();
      });
      expect(seen, name).toEqual([]);
    }
  });
});
