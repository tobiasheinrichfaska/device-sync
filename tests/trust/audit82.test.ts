// Audit round 82 (trust): devices that demote each other made the closure oscillate until its round
// cap (quadratic CPU). A voucher flag that flipped MAX_VOUCHER_FLIPS times is pinned to non-voucher;
// rounds are synchronous, so the result does not depend on any order.
import { beforeAll, describe, expect, it } from 'vitest';
import { generateDeviceKeys, publicKeys } from '../../src/core/index.ts';
import { merge, type Replica } from '../../src/log/index.ts';
import { DEVICE_COLLECTION, computeTrust, newDeviceId } from '../../src/trust/index.ts';
import {
  emptyOf,
  enter,
  holding,
  known,
  opts,
  prng,
  signed,
  writeRaw,
  type Dev,
} from './helpers.ts';

const ADMIN = opts();
const VIEWER = 'device-' + 'e'.repeat(32);
const PAIRS = 200;

/** A device with a unique id (the shared helper repeats ids after 256 devices). */
async function uniqueDev(n: number): Promise<Dev> {
  const bytes = new Uint8Array(16);
  bytes[0] = n >> 8;
  bytes[1] = n & 255;
  bytes[2] = 82;
  const id = newDeviceId(bytes);
  const keys = await generateDeviceKeys();
  const pub = await publicKeys(keys);
  return { id, name: 'P' + n, keys, intro: { device: id, name: 'P' + n, ...pub } };
}

let a: Dev;
let puppets: Dev[];
let base: Replica;
let writes: Replica[];

beforeAll(async () => {
  a = await uniqueDev(5000);
  puppets = [];
  for (let i = 0; i < PAIRS * 2; i++) puppets.push(await uniqueDev(i));
  base = emptyOf(a);
  for (const p of puppets) base = await enter(a, base, p, 'admin', ADMIN);
  writes = [];
  for (let i = 0; i < PAIRS; i++) {
    const x = puppets[2 * i] as Dev;
    const y = puppets[2 * i + 1] as Dev;
    for (const [from, to] of [
      [x, y],
      [y, x],
    ] as const) {
      const mine = merge(emptyOf(from), base.log).replica;
      writes.push(await signed(writeRaw(mine, DEVICE_COLLECTION, to.id, { role: 'user' }), from));
    }
  }
}, 120_000);

const outcome = async (view: Replica): Promise<string> => {
  const t = await computeTrust(view, [known(a, 'admin')], ADMIN);
  return JSON.stringify([t.trusted.map((d) => [d.device, d.role]).sort(), [...t.reasons]]);
};

describe('mutually demoting vouchers (audit 82)', () => {
  it('derives within a small multiple of the writes, not quadratic', async () => {
    const view = holding(VIEWER, base, ...writes);
    let best = Infinity;
    let line = '';
    for (let i = 0; i < 3; i++) {
      const t0 = performance.now();
      line = await outcome(view);
      best = Math.min(best, performance.now() - t0);
    }
    expect(best).toBeLessThan(1500);
    // A and every puppet stay in the potential trust; all roles are the demoted ones
    expect(JSON.parse(line)[0]).toHaveLength(PAIRS * 2 + 1);
  }, 60_000);

  it('gives the same result for shuffled delivery order', async () => {
    const rnd = prng(82);
    const first = await outcome(holding(VIEWER, base, ...writes));
    for (let i = 0; i < 3; i++) {
      const order = [...writes].sort(() => rnd() - 0.5);
      const rev = i === 0 ? [...order].reverse() : order;
      expect(await outcome(holding(VIEWER, ...rev, base))).toBe(first);
    }
  }, 60_000);
});

describe('removal pass: a junk removal per rank level (audit 82)', () => {
  const K = 1600;
  it('does not rebuild the reachability tree at every level', async () => {
    const o = opts();
    const ds: Dev[] = [];
    for (let i = 0; i <= K; i++) ds.push(await uniqueDev(10_000 + i));
    const junk: Dev[] = [];
    for (let i = 0; i < K; i++) junk.push(await uniqueDev(20_000 + i));
    const fields = (d: Dev, role: string) => ({
      name: d.name,
      sig: d.intro.sig,
      dh: d.intro.dh,
      role,
    });
    let log = emptyOf(VIEWER);
    for (let i = 0; i < K; i++) {
      const d = ds[i] as Dev;
      const j = junk[i] as Dev;
      // d introduces the next link and a junk device, then removes the junk device (raw writes:
      // building the chain with addDevice would cost a derivation per step)
      let r = writeRaw(
        emptyOf(d),
        DEVICE_COLLECTION,
        (ds[i + 1] as Dev).id,
        fields(ds[i + 1] as Dev, 'admin'),
      );
      r = writeRaw(r, DEVICE_COLLECTION, j.id, fields(j, 'user'));
      r = writeRaw(r, DEVICE_COLLECTION, j.id, { removed: true });
      log = merge(log, (await signed(r, d)).log).replica;
    }
    const view = log;
    let best = Infinity;
    let t = await computeTrust(view, [known(ds[0] as Dev, 'admin')], o);
    for (let i = 0; i < 3; i++) {
      const t0 = performance.now();
      t = await computeTrust(view, [known(ds[0] as Dev, 'admin')], o);
      best = Math.min(best, performance.now() - t0);
    }
    expect(t.removed).toHaveLength(K);
    expect(t.trusted).toHaveLength(K + 1);

    expect(best).toBeLessThan(1500);
  }, 120_000);
});
