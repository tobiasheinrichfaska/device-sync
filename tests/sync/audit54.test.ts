// audit 54: an absent peer must not keep the driver busy for ever (`again` after a round timeout).
import { describe, expect, it } from 'vitest';
import { note, rounds, step, world, type Member } from './helpers.ts';

describe('sync audit 54', () => {
  it('a round that timed out against an absent peer does not keep the report busy', async () => {
    const w = await world(['A', 'B']);
    const [a, b] = w.members as [Member, Member];
    await rounds(w, 6);
    note(a, 'k', 'v');
    await step(w, a); // asks B, B never answers
    void b;
    w.advance(31_000);
    await step(w, a); // the round times out here
    w.advance(30_000);
    let last = await step(w, a);
    w.advance(1000);
    last = await step(w, a);
    expect(last.busy).toBe(false);
    expect(last.nextMs).toBe(10_000);
    w.advance(30_000);
    last = await step(w, a);
    expect(last.busy).toBe(false);
    expect(last.nextMs).toBe(10_000);
  }, 60000);
});
