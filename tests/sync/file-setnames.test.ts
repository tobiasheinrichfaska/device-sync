import { describe, expect, it } from 'vitest';
import { emptyReplica, write, type Replica } from '../../src/log/index.ts';
import {
  makeExchangeFile,
  takeExchangeFile,
  type ExchangeFileConfig,
  type SyncConfig,
} from '../../src/sync/index.ts';
import { world, type Member } from './helpers.ts';

const NOW = 1_800_000_000_000;
const cfgOf = (m: Member, sets: NonNullable<SyncConfig['sets']>): ExchangeFileConfig => ({
  ...m.config,
  sets,
  post: {},
});
const put = (r: Replica, id: string): Replica => {
  const o = write(r, 'rows', id, { v: 1 }, { time: 1 });
  if (!o.ok) throw new Error(o.reason);
  return o.replica;
};

describe('exchange file: integer-like data set names', () => {
  const orders = [
    ['7'],
    ['plan', '7'],
    ['7', 'plan'],
    ['b', '1', 'a', '2024'],
    ['2024', 'a', '1', 'b'],
  ];
  for (const names of orders) {
    it(`set names ${names.join(',')} survive make then take`, async () => {
      const w = await world(['A', 'B']);
      const [a, b] = w.members as [Member, Member];
      const sets: NonNullable<SyncConfig['sets']> = Object.fromEntries(names.map((n) => [n, {}]));
      const held = {
        sets: Object.fromEntries(names.map((n) => [n, put(emptyReplica(a.id), 'r1')])),
      };
      const made = await makeExchangeFile(cfgOf(a, sets), {
        to: b.id,
        replica: a.replica,
        held,
        nowMs: NOW,
      });
      if (!made.ok) throw new Error(made.reason);
      const took = await takeExchangeFile(cfgOf(b, sets), {
        file: made.file,
        replica: b.replica,
        nowMs: NOW,
      });
      if (!took.ok) throw new Error(`${took.reason} ${took.detail}`);
      for (const n of names) expect(took.sets[n]).toBeDefined();
    });
  }
});
