import { describe, expect, it } from 'vitest';
import { pruneAnswer } from '../../src/log/protocol.ts';
import { seen } from '../../src/log/vector.ts';
import type { Change, DeviceId, VersionVector } from '../../src/log/types.ts';
import { prng } from './helpers.ts';

const recordKey = (c: Change): string => JSON.stringify([c.collection, c.id]);

/** The earlier implementation, kept as the reference: whole passes until nothing changes. */
function referencePrune(
  list: readonly Change[],
  requireSig: boolean,
  deleteKeys: ReadonlySet<string>,
  vector: VersionVector,
  unsendable: (change: Change) => boolean = () => false,
): Change[] {
  let sent = list;
  for (;;) {
    const present = new Set(sent.filter((c) => c.kind === 'delete').map(recordKey));
    const cut = new Set<DeviceId>();
    const reach = new Map<DeviceId, number>();
    const reachOf = (device: DeviceId): number =>
      Math.max(seen(vector, device), reach.get(device) ?? 0);
    const out: Change[] = [];
    for (const change of list) {
      if (cut.has(change.device)) continue;
      const key = recordKey(change);
      if (
        (requireSig && !change.sig) ||
        unsendable(change) ||
        (change.kind === 'redacted' && deleteKeys.has(key) && !present.has(key)) ||
        Object.entries(change.knew ?? {}).some(([device, n]) => n > reachOf(device))
      ) {
        cut.add(change.device);
        continue;
      }
      out.push(change);
      reach.set(change.device, change.seq);
    }
    if (out.length === sent.length) return out;
    sent = out;
  }
}

const change = (
  device: string,
  seq: number,
  kind: Change['kind'],
  id: string,
  extra: Partial<Change> = {},
  signed = true,
): Change => ({
  device,
  seq,
  clock: seq,
  collection: 'c',
  id,
  kind,
  ...(signed ? { sig: 's' } : {}),
  ...extra,
});

describe('pruneAnswer equals the earlier pass-by-pass implementation', () => {
  it('on 30000 random logs (any order, any knew, any vector, any hook)', () => {
    const random = prng(20261207);
    const pick = (n: number): number => Math.floor(random() * n);
    let nonTrivial = 0;
    for (let run = 0; run < 30000; run += 1) {
      const devices = ['A', 'B', 'C', 'D'].slice(0, 1 + pick(4));
      const records = ['r0', 'r1', 'r2', 'r3'].slice(0, 1 + pick(4));
      const total = pick(26);
      const counters = new Map<string, number>();
      const log: Change[] = [];
      for (let i = 0; i < total; i += 1) {
        const device = devices[pick(devices.length)]!;
        const seq = (counters.get(device) ?? 0) + 1;
        counters.set(device, seq);
        const roll = random();
        const kind: Change['kind'] = roll < 0.4 ? 'set' : roll < 0.65 ? 'delete' : 'redacted';
        const knew: Record<string, number> = {};
        if (random() < 0.6) {
          for (const other of devices) {
            if (random() < 0.5) knew[other] = pick(8);
          }
        }
        log.push(
          change(
            device,
            seq,
            kind,
            records[pick(records.length)]!,
            Object.keys(knew).length > 0 ? { knew } : {},
            random() >= 0.1,
          ),
        );
      }
      if (random() < 0.3) {
        // Another interleaving of the devices (not causal at all; a device's own numbers stay in order,
        // as in every log, since reach is "the last kept number").
        const queues = devices.map((d) => log.filter((c) => c.device === d));
        log.length = 0;
        for (;;) {
          const open = queues.filter((q) => q.length > 0);
          if (open.length === 0) break;
          log.push(open[pick(open.length)]!.shift()!);
        }
      }
      const vector: Record<string, number> = {};
      for (const device of devices) if (random() < 0.4) vector[device] = pick(6);
      const deleteKeys = new Set<string>();
      for (const record of records)
        if (random() < 0.7) deleteKeys.add(JSON.stringify(['c', record]));
      const blocked = new Set<Change>();
      for (const c of log) if (random() < 0.05) blocked.add(c);
      const unsendable = random() < 0.5 ? (c: Change): boolean => blocked.has(c) : undefined;
      const requireSig = random() < 0.7;
      const expected = referencePrune(log, requireSig, deleteKeys, vector, unsendable);
      const actual = pruneAnswer(log, requireSig, deleteKeys, vector, unsendable);
      expect(actual.length === expected.length && actual.every((c, i) => c === expected[i])).toBe(
        true,
      );
      if (expected.length < log.length && expected.length > 0) nonTrivial += 1;
    }
    // The generator really exercises cutting (a check that it is not vacuous).
    expect(nonTrivial).toBeGreaterThan(2000);
  });

  it('on logs of a causal shape (long chains of erased changes and deletions)', () => {
    const random = prng(7);
    for (let run = 0; run < 300; run += 1) {
      const steps = 1 + Math.floor(random() * 40);
      const log = chain(steps, random() < 0.5 ? steps : Math.floor(random() * steps) + 1);
      const keys = new Set(log.filter((c) => c.kind === 'delete').map(recordKey));
      const expected = referencePrune(log, true, keys, {});
      const actual = pruneAnswer(log, true, keys, {});
      expect(actual).toEqual(expected);
    }
  });
});

/**
 * The crafted log: device A writes X(t) and deletes Y(t), device B writes Y(t) and deletes X(t-1);
 * the written changes are erased by the deletions. The deletion of the last record carries no
 * signature, so cutting it takes one more link of the chain per pass.
 */
function chain(steps: number, unsignedFrom = steps): Change[] {
  const log: Change[] = [];
  for (let t = 1; t <= steps; t += 1) {
    log.push(change('A', 2 * t - 1, 'redacted', `X${t}`));
    log.push(change('A', 2 * t, 'delete', `Y${t}`, {}, t < unsignedFrom));
    log.push(change('B', 2 * t - 1, 'redacted', `Y${t}`));
    log.push(change('B', 2 * t, 'delete', t === 1 ? 'Z' : `X${t - 1}`));
  }
  return log;
}

describe('pruneAnswer cost', () => {
  const time = (steps: number): { ms: number; kept: number } => {
    const log = chain(steps, steps);
    const keys = new Set(log.filter((c) => c.kind === 'delete').map(recordKey));
    let best = Infinity;
    let kept = -1;
    for (let attempt = 0; attempt < 6; attempt += 1) {
      const start = performance.now();
      kept = pruneAnswer(log, true, keys, {}).length;
      best = Math.min(best, performance.now() - start);
    }
    return { ms: best, kept };
  };

  it('a dependency chain of erased changes and deletions is cut in linear time', () => {
    time(2000); // warm up
    // Linear is about 4; the earlier passes gave 16 to 20 (and seconds). A loaded machine can
    // disturb one measurement, so a run passes when any of three measurements is clearly below
    // the quadratic ratio; a quadratic implementation fails all three.
    let ratio = Infinity;
    let largest = Infinity;
    for (let run = 0; run < 3 && ratio >= 10; run += 1) {
      const small = time(2000);
      const large = time(8000);
      // The whole chain is cut back to the first link.
      expect(small.kept).toBeLessThan(10);
      expect(large.kept).toBeLessThan(10);
      ratio = Math.min(ratio, large.ms / Math.max(small.ms, 0.5));
      largest = Math.min(largest, large.ms);
    }
    expect(ratio).toBeLessThan(10);
    expect(largest).toBeLessThan(1500);
  });
});
