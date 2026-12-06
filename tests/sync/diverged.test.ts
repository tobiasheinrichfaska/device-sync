// A device restored from a backup writes a number again with other content: two honest peers each hold
// one version. Every file between them is refused (a tip is an unproven claim); the refusal must be
// visible at the top level of the result (`diverged`), never silent.
import { describe, expect, it } from 'vitest';
import {
  changeAt,
  insertSignatures,
  merge,
  proveEquivocation,
  signOwnChanges,
  write,
} from '../../src/log/index.ts';
import {
  makeExchangeFile,
  takeExchangeFile,
  type ExchangeFileConfig,
} from '../../src/sync/index.ts';
import { APP, SET, note, rounds, step, world, type Member } from './helpers.ts';

const NOW = 1_800_000_000_000;
const cfgOf = (m: Member): ExchangeFileConfig => ({ ...m.config, post: {} });

describe('diverged histories are surfaced', () => {
  it('exchange files: the refusal is a top-level field, and the evidence proves the double signature', async () => {
    const w = await world(['A', 'B', 'C']);
    const [a, b, c] = w.members as [Member, Member, Member];
    const backup = a.replica; // A's device before the fork
    const sign = async (m: Member): Promise<void> => {
      m.replica = insertSignatures(
        m.replica,
        await signOwnChanges(APP, m.keys.signing.privateKey, m.replica, SET),
      );
    };
    const writeNote = async (id: string, v: string): Promise<void> => {
      const out = write(a.replica, 'notes', id, { text: v }, { time: 1, by: 'A' });
      if (!out.ok) throw new Error(out.reason);
      a.replica = out.replica;
      await sign(a);
    };
    await writeNote('x', 'orig');
    b.replica = merge(b.replica, a.replica.log).replica;
    // A restored from the backup writes the same number again, other text
    a.replica = backup;
    await writeNote('x', 'FORK');
    c.replica = merge(c.replica, a.replica.log).replica;
    const seq = a.replica.vector[a.id] as number;
    const atB = changeAt(b.replica, a.id, seq)!;
    const atC = changeAt(c.replica, a.id, seq)!;
    expect(atB.check).not.toBe(atC.check);

    // honest B writes something new; its file to C is refused, and says so at the top level
    note(b, 'n1', 'from B');
    await sign(b);
    const made = await makeExchangeFile(cfgOf(b), { to: c.id, replica: b.replica, nowMs: NOW });
    if (!made.ok) throw new Error(made.reason);
    const took = await takeExchangeFile(cfgOf(c), {
      file: made.file,
      replica: c.replica,
      nowMs: NOW,
    });
    if (!took.ok) throw new Error(took.reason);
    expect(took.refused[SET]).toBeDefined();
    expect(took.diverged).toEqual([
      expect.objectContaining({ peer: b.id, set: SET, reason: took.refused[SET] }),
    ]);
    expect(['diverged:tip-mismatch', 'forged:equivocation']).toContain(took.diverged[0]?.reason);
    expect(took.replica.collections.notes?.n1).toBeUndefined();

    // the recipe: both versions in hand prove the culprit (only this proof may be acted on)
    const key = a.keys.signing.publicKey;
    expect(await proveEquivocation(atB, atC, key, APP, SET)).toBe(true);
  });

  it('relay sessions: the report carries diverged', async () => {
    const w = await world(['A', 'B', 'C']);
    const [a, b, c] = w.members as [Member, Member, Member];
    await rounds(w, 3);
    const backup = a.replica;
    note(a, 'x', 'orig');
    await step(w, a); // signs
    b.replica = merge(b.replica, a.replica.log).replica;
    a.replica = backup;
    note(a, 'x', 'FORK');
    a.replica = insertSignatures(
      a.replica,
      await signOwnChanges(APP, a.keys.signing.privateKey, a.replica, SET),
    );
    c.replica = merge(c.replica, a.replica.log).replica;
    note(b, 'n1', 'from B');
    const seen = new Set<string>();
    for (let i = 0; i < 8; i += 1) {
      for (const m of [b, c]) {
        const r = await step(w, m);
        for (const d of r.diverged)
          seen.add(`${m.name}<-${d.peer === b.id ? 'B' : d.peer === c.id ? 'C' : '?'}`);
      }
      w.advance(1000);
    }
    expect(seen.size).toBeGreaterThan(0);
    expect(c.replica.collections.notes?.n1).toBeUndefined();
  });
});
