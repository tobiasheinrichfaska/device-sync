// One voucher that enters N devices and writes `removed: true` into each must not make the
// derivation quadratic (every removal used to run a walk over the whole member graph).
import { describe, expect, it } from 'vitest';
import { base64url } from '../../src/core/index.ts';
import { emptyReplica, merge, write } from '../../src/log/index.ts';
import { DEVICE_COLLECTION, newDeviceId, vouchRoles } from '../../src/trust/index.ts';
import { deriveSync } from '../../src/trust/derive.ts';
import { opts } from './helpers.ts';

const N = 3000;
const VIEWER = 'device-' + '1'.repeat(32);

const id = (i: number) =>
  newDeviceId(new Uint8Array(16).map((_, k) => (k === 15 ? i & 255 : k === 14 ? i >> 8 : 9)));
const point = (i: number, tag: number) =>
  base64url(
    new Uint8Array(65).map((_, k) =>
      k === 0 ? 4 : k === 1 ? tag : k === 2 ? i & 255 : k === 3 ? i >> 8 : 5,
    ),
  );

describe('removal scale', () => {
  it(`one voucher removing ${N} devices is derived in near-linear time`, () => {
    let boss = emptyReplica(id(0));
    for (let i = 1; i <= N; i += 1) {
      const w = write(
        boss,
        DEVICE_COLLECTION,
        id(i),
        { name: `D${i}`, sig: point(i, 1), dh: point(i, 2), role: 'member', removed: true },
        {},
      );
      if (!w.ok) throw new Error(w.reason);
      boss = w.replica;
    }
    const view = merge(emptyReplica(VIEWER), boss.log).replica;
    const first = {
      device: id(0),
      name: 'D0',
      sig: point(0, 1),
      dh: point(0, 2),
      role: 'admin',
      since: '2026-11-10',
      checkCode: '1111 2222 3333 4444 5555',
    };
    const start = performance.now();
    const t = deriveSync(view, [first], opts(vouchRoles(['admin']))).trust;
    const ms = performance.now() - start;
    process.stderr.write(`\nderiveSync(${N} removals by one voucher): ${ms.toFixed(0)} ms\n`);
    expect(t.trusted.map((d) => d.device)).toEqual([id(0)]);
    // quadratic code needs ~2 s here (3.4 s at 4000); linear needs well under 0.3 s
    expect(ms).toBeLessThan(1200);
  }, 120_000);

  it(`one remover of higher rank removing ${N} lower-rank devices is derived in near-linear time`, () => {
    const entry = (i: number, role: string) => ({
      name: `D${i}`,
      sig: point(i, 1),
      dh: point(i, 2),
      role,
    });
    const R = N + 1;
    // boss (met, rank 0) enters N admins (rank 1); each of them enters the remover (rank 2), so no
    // single admin is on every chain to the remover; the remover then removes all N of them.
    let boss = emptyReplica(id(0));
    for (let i = 1; i <= N; i += 1) {
      const w = write(boss, DEVICE_COLLECTION, id(i), entry(i, 'admin'), {});
      if (!w.ok) throw new Error(w.reason);
      boss = w.replica;
    }
    const logs = [...boss.log];
    for (let i = 1; i <= N; i += 1) {
      const w = write(emptyReplica(id(i)), DEVICE_COLLECTION, id(R), entry(R, 'admin'), {});
      if (!w.ok) throw new Error(w.reason);
      logs.push(...w.replica.log);
    }
    let remover = emptyReplica(id(R));
    for (let i = 1; i <= N; i += 1) {
      const w = write(
        remover,
        DEVICE_COLLECTION,
        id(i),
        { ...entry(i, 'admin'), removed: true },
        {},
      );
      if (!w.ok) throw new Error(w.reason);
      remover = w.replica;
    }
    logs.push(...remover.log);
    const view = merge(emptyReplica(VIEWER), logs).replica;
    const first = {
      device: id(0),
      name: 'D0',
      sig: point(0, 1),
      dh: point(0, 2),
      role: 'admin',
      since: '2026-11-10',
      checkCode: '1111 2222 3333 4444 5555',
    };
    const start = performance.now();
    const t = deriveSync(view, [first], opts(vouchRoles(['admin']))).trust;
    const ms = performance.now() - start;
    process.stderr.write(
      `\nderiveSync(${N} lower-rank removals by one remover): ${ms.toFixed(0)} ms\n`,
    );
    expect(t.trusted.map((d) => d.device)).toEqual([id(0)]);
    expect(ms).toBeLessThan(1200);
  }, 120_000);
});
