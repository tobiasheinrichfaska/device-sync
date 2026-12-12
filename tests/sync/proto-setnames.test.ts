import { describe, expect, it } from 'vitest';
import { emptyReplica } from '../../src/log/index.ts';
import {
  makeExchangeFile,
  syncOnce,
  takeExchangeFile,
  type ExchangeFileConfig,
  type SyncConfig,
} from '../../src/sync/index.ts';
import { world, type Member } from './helpers.ts';

const NOW = 1_800_000_000_000;
const NAMES = ['constructor', 'toString', 'valueOf', 'hasOwnProperty', 'isPrototypeOf'];
const sets = (): NonNullable<SyncConfig['sets']> => Object.fromEntries(NAMES.map((n) => [n, {}]));
const fileCfg = (m: Member): ExchangeFileConfig => ({ ...m.config, sets: sets(), post: {} });

describe('data set names that are Object.prototype members', () => {
  it('make and take an exchange file with empty held sets', async () => {
    const w = await world(['A', 'B']);
    const [a, b] = w.members as [Member, Member];
    const made = await makeExchangeFile(fileCfg(a), {
      to: b.id,
      replica: a.replica,
      held: { sets: {} },
      nowMs: NOW,
    });
    if (!made.ok) throw new Error(made.reason);
    for (const n of NAMES) {
      expect(Object.hasOwn(made.sets, n)).toBe(true);
      expect(made.sets[n]?.log).toEqual([]);
    }
    const took = await takeExchangeFile(fileCfg(b), {
      file: made.file,
      replica: b.replica,
      held: { sets: {} },
      nowMs: NOW,
    });
    if (!took.ok) throw new Error(`${took.reason} ${took.detail}`);
    for (const n of NAMES) {
      expect(Object.hasOwn(took.sets, n)).toBe(true);
      expect(took.sets[n]?.device).toBe(b.id);
    }
  });

  it('syncOnce with empty held sets does not throw', async () => {
    const w = await world(['A', 'B']);
    const [a] = w.members as [Member, Member];
    const res = await syncOnce({ ...a.config, sets: sets() }, a.state, a.replica, w.now(), {
      sets: {},
    });
    if (!res.ok) throw new Error(res.reason);
    for (const n of NAMES) expect(Object.hasOwn(res.sets, n)).toBe(true);
    expect(emptyReplica(a.id).device).toBe(a.id);
  });
});
