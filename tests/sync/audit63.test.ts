// Audit 63: the stand memory is looked up by OWN members only, so a memory read back with plain
// JSON.parse and a data set named like an Object.prototype member never makes makeExchangeFile throw.
import { describe, expect, it } from 'vitest';
import {
  makeExchangeFile,
  type ExchangeFileConfig,
  type SyncConfig,
} from '../../src/sync/index.ts';
import { ownEntry } from '../../src/sync/wire.ts';
import { world, type Member } from './helpers.ts';

const NOW = 1_800_000_000_000;
const NAMES = ['constructor', 'toString', 'valueOf', 'hasOwnProperty'];
const sets = (): NonNullable<SyncConfig['sets']> => Object.fromEntries(NAMES.map((n) => [n, {}]));
const fileCfg = (m: Member): ExchangeFileConfig => ({ ...m.config, sets: sets(), post: {} });

describe('audit 63: stand memory lookup uses own members only', () => {
  it('ownEntry never finds Object.prototype members of a JSON-parsed memory', () => {
    const memory = JSON.parse('{"peer":{}}') as Record<string, Record<string, unknown>>;
    for (const name of NAMES) expect(ownEntry(ownEntry(memory, 'peer'), name)).toBeUndefined();
    expect(ownEntry(ownEntry(memory, 'toString'), 'x')).toBeUndefined();
  });

  it('makeExchangeFile does not throw for a JSON-parsed memory and prototype-named sets', async () => {
    const w = await world(['A', 'B']);
    const [a, b] = w.members as [Member, Member];
    const memory = JSON.parse(JSON.stringify({ [b.id]: {} })) as never;
    const made = await makeExchangeFile(fileCfg(a), {
      to: b.id,
      replica: a.replica,
      held: { sets: {} },
      memory,
      nowMs: NOW,
    });
    expect(made.ok).toBe(true);
  });
});
