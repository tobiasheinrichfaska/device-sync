// audit 55: a `poll` ask hook that answers a duplicate, an invalid id or over 200 ids does not end polling.
import { describe, expect, it } from 'vitest';
import { mintProof } from './helpers.ts';
import { DEV, DEV2, r2Harness } from './helpers-r2.ts';

describe('poll: a messy ask list is cleaned, not fatal', () => {
  it('keeps polling and asks only valid distinct ids, at most 200', async () => {
    const ctl = new AbortController();
    let sleeps = 0;
    const bodies: string[] = [];
    const h = await r2Harness(
      {
        sleep: () => {
          if (++sleeps >= 2) ctl.abort();
          return Promise.resolve();
        },
      },
      undefined,
      (inner) => (url, init) => {
        if (typeof init?.body === 'string') bodies.push(init.body);
        return inner(url, init);
      },
    );
    const e = await h.client.enrol({ proof: await mintProof('alpha', h.server.now()) });
    expect(e.ok).toBe(true);
    const many = Array.from(
      { length: 300 },
      (_, i) => `geraet-${i.toString(16).padStart(32, '0')}`,
    );
    const answers: unknown[][] = [[DEV, DEV, 'nonsense', 5, DEV2], many];
    let n = 0;
    const r = await h.client.poll(() => undefined, {
      signal: ctl.signal,
      ask: () => answers[Math.min(n++, 1)] as string[],
    });
    expect(r.kind).toBe('aborted');
    const asks = bodies
      .map((b) => {
        try {
          return (JSON.parse(b) as { anwesend?: string[] }).anwesend;
        } catch {
          return undefined;
        }
      })
      .filter((a): a is string[] => Array.isArray(a));
    expect(asks[0]).toEqual([DEV, DEV2]);
    expect(asks[1]).toHaveLength(200);
  });
});
