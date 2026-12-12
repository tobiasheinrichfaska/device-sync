// Audit 50: an exchange file offers the same envelopes as a relay exchange (current days first).
import { describe, expect, it } from 'vitest';
import {
  makeExchangeFile,
  takeExchangeFile,
  type ExchangeFileConfig,
} from '../../src/sync/index.ts';
import { fake } from '../post/helpers.ts';
import { APP, world, type Member } from './helpers.ts';

const NOW = 1_800_000_000_000;
const day = (offset: number): string =>
  new Date(NOW - offset * 86_400_000).toISOString().slice(0, 10);

describe('audit 50: exchange file envelope choice', () => {
  it('the current day comes first, not the last ones in arrival order', async () => {
    const w = await world(['A', 'B']);
    const [a, b] = w.members as [Member, Member];
    const cfg: ExchangeFileConfig = {
      ...a.config,
      sets: {},
      post: {},
      limits: { maxExchangeEnvelopes: 5 },
    };
    const items = [
      ...Array.from({ length: 3 }, () => fake(day(0), 0, APP)),
      ...Array.from({ length: 6 }, () => fake(day(5), 0, APP)),
    ];
    const made = await makeExchangeFile(cfg, {
      to: b.id,
      replica: a.replica,
      held: { mailbox: { items } },
      nowMs: NOW,
    });
    if (!made.ok) throw new Error(made.reason);
    expect(made.envelopes).toBe(5);
    const took = await takeExchangeFile(
      { ...b.config, sets: {}, post: {} },
      {
        file: made.file,
        replica: b.replica,
        nowMs: NOW,
      },
    );
    if (!took.ok) throw new Error(took.reason);
    const days = took.mailbox.items.map((e) => e.day);
    expect(days.filter((d) => d === day(0))).toHaveLength(3);
    expect(days.filter((d) => d === day(5))).toHaveLength(2);
  });
});
