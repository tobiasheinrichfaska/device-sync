// Audit 51: the exchange file maker never produces a file the reader refuses.
import { describe, expect, it } from 'vitest';
import { emptyReplica, remove, write, type Replica } from '../../src/log/index.ts';
import {
  makeExchangeFile,
  takeExchangeFile,
  type ExchangeFileConfig,
} from '../../src/sync/index.ts';
import { world, type Member } from './helpers.ts';

const TRUST_SET = 'main';
const NOW = 1_800_000_000_000;

describe('audit 51: exchange file piece bound', () => {
  it('a record written thousands of times and then deleted gives too-large, never a file bad-payload refuses', async () => {
    const w = await world(['A', 'B']);
    const [a, b] = w.members as [Member, Member];
    const judge = { allowFinalDelete: () => true };
    const cfgA: ExchangeFileConfig = { ...a.config, judge, post: {} };
    const cfgB: ExchangeFileConfig = { ...b.config, judge, post: {} };
    let r: Replica = a.replica;
    for (let i = 0; i < 9000; i += 1) {
      const out = write(r, 'rows', 'r', { v: i }, { time: 1 });
      if (!out.ok) throw new Error(out.reason);
      r = out.replica;
    }
    const gone = remove(r, 'rows', 'r', { time: 1 });
    if (!gone.ok) throw new Error(gone.reason);
    // the first file may only carry the device list (the big group does not fit beside it), the next one
    // (the recipient's stand known) must carry the group alone: a file the reader takes or no file
    let held = emptyReplica(b.id);
    let memory: Record<string, Record<string, Record<string, number>>> | undefined;
    for (let round = 0; round < 3; round += 1) {
      const made = await makeExchangeFile(cfgA, {
        to: b.id,
        replica: gone.replica,
        nowMs: NOW,
        ...(memory ? { memory } : {}),
      });
      if (!made.ok) {
        expect(made.reason).toBe('too-large');
        return;
      }
      const took = await takeExchangeFile(cfgB, { file: made.file, replica: held, nowMs: NOW });
      expect(took.ok).toBe(true);
      if (!took.ok) return;
      held = took.replica;
      memory = { [b.id]: { [TRUST_SET]: { ...held.vector } } };
    }
    throw new Error('the big group was neither refused nor taken');
  }, 120_000);
});
