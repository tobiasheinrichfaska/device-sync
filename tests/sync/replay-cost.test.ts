// A relay that replays old messages (and swaps `from`) costs a bounded, flat amount of work per step: the
// state of the driver does not grow with the replayed messages and the step time stays flat while the
// replayed messages are the same size. (An attacker that replays ever LARGER messages makes steps cost more,
// in proportion to the bytes it makes the device read: that is the size of the input, not growth of state.)
import { describe, expect, it } from 'vitest';
import type { CollectedMessage } from '../../src/relay/index.ts';
import { note, prng, step, world, type Member } from './helpers.ts';

interface Entries {
  total: number;
  biggest: number;
}
/** Entries of every Map, Set and array reachable from a value (bounded depth), and the biggest one. */
function entriesOf(root: unknown): Entries {
  const seen = new Set<unknown>();
  const out: Entries = { total: 0, biggest: 0 };
  const walk = (o: unknown, depth: number): void => {
    if (typeof o !== 'object' || o === null || seen.has(o) || depth > 8) return;
    seen.add(o);
    if (o instanceof Uint8Array) return;
    if (o instanceof Map || o instanceof Set) {
      out.total += o.size;
      out.biggest = Math.max(out.biggest, o.size);
      for (const v of o instanceof Map ? o.values() : []) walk(v, depth + 1);
      return;
    }
    if (Array.isArray(o)) {
      out.total += o.length;
      out.biggest = Math.max(out.biggest, o.length);
      for (const v of o.slice(0, 20)) walk(v, depth + 1);
      return;
    }
    for (const v of Object.values(o)) walk(v, depth + 1);
  };
  walk(root, 0);
  return out;
}

const median = (xs: number[]): number => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)]!;

describe('a relay that replays old messages', () => {
  it('600 steps: flat step cost and bounded state', async () => {
    const rnd = prng(5);
    const w = await world(['A', 'B'], {
      seed: 9,
      relayWrap: (inner) => {
        const archive: CollectedMessage[] = [];
        return {
          deviceId: () => inner.deviceId(),
          drop: inner.drop.bind(inner),
          collectAll: async (o: Parameters<typeof inner.collectAll>[0]) => {
            const got = await inner.collectAll(o);
            if (!got.ok) return got;
            // the attacker keeps the first 30 messages it sees and replays them for ever
            for (const m of got.value.messages) if (archive.length < 30) archive.push(m);
            const replay = [];
            for (let k = 0; k < 30 && archive.length; k++) {
              replay.push(archive[Math.floor(rnd() * archive.length)]!);
            }
            const swapped = replay.map((m) =>
              rnd() < 0.15 ? { ...m, from: got.value.messages[0]?.from ?? m.from } : m,
            );
            return {
              ok: true,
              value: { ...got.value, messages: [...got.value.messages, ...swapped].slice(0, 500) },
            };
          },
        } as typeof inner;
      },
    });
    const [a, b] = w.members as [Member, Member];
    const times: number[] = [];
    let early: Entries | undefined;
    for (let s = 0; s < 600; s += 1) {
      if (s % 20 === 0) note([a, b][(s / 20) % 2]!, 'n' + s, 'v' + s);
      const t0 = performance.now();
      for (const m of [a, b]) await step(w, m);
      times.push(performance.now() - t0);
      if (s === 99) early = entriesOf(a.state);
      w.advance(1000);
    }
    const first = median(times.slice(0, 100));
    const last = median(times.slice(-100));
    expect(last / first).toBeLessThan(2);
    const late = entriesOf(a.state);
    expect(late.total).toBeLessThanOrEqual(early!.total + 20);
    expect(late.biggest).toBeLessThanOrEqual(Math.max(early!.biggest, 64));
    expect(a.state.assembler.bufferedBytes).toBeLessThan(1_000_000);
    expect(a.replica.collections.notes?.n580).toBeDefined();
    expect(b.replica.collections.notes?.n560).toBeDefined();
  }, 300_000);
});
