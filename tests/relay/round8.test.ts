// Relay round 8: poll handlers never overlap, an aborted caller starts no enrolment, takeInviteReplies keeps
// the messages when the clock is unusable.
import { describe, expect, it } from 'vitest';
import { encodeInviteReply, takeInviteReplies } from '../../src/relay/index.ts';
import { mintProof } from './helpers.ts';
import { r2Harness } from './helpers-r2.ts';

describe('poll: handlers never overlap', () => {
  it('a handler slower than timeoutMs is waited for, never run twice at once', async () => {
    const h = await r2Harness({ timeoutMs: 60, poll: { busyMs: 1, idleMs: 2 } });
    const r = await h.client.enrol({ proof: await mintProof('alpha', h.server.now()) });
    expect(r.ok).toBe(true);
    const ctl = new AbortController();
    let running = 0;
    let maxRunning = 0;
    let calls = 0;
    const p = h.client.poll(
      async () => {
        calls += 1;
        running += 1;
        maxRunning = Math.max(maxRunning, running);
        await new Promise((res) => setTimeout(res, 150));
        running -= 1;
      },
      { signal: ctl.signal },
    );
    await new Promise((res) => setTimeout(res, 700));
    ctl.abort();
    expect(await p).toMatchObject({ ok: false, kind: 'aborted' });
    expect(calls).toBeGreaterThan(0);
    expect(maxRunning).toBe(1);
  });
});

describe('enrol and renew with an aborted signal', () => {
  it('start no flight: the one-time proof is not spent', async () => {
    const h = await r2Harness({});
    const proof = await mintProof('alpha', h.server.now());
    const ctl = new AbortController();
    ctl.abort();
    expect(await h.client.enrol({ proof }, { signal: ctl.signal })).toMatchObject({
      ok: false,
      kind: 'aborted',
    });
    expect(await h.client.enrol({ proof })).toMatchObject({ ok: true });
    expect(await h.client.renew({ signal: ctl.signal })).toMatchObject({
      ok: false,
      kind: 'aborted',
    });
  });
});

describe('takeInviteReplies with an unusable clock', () => {
  it('keeps the reply messages in rest', () => {
    const content = encodeInviteReply('alpha', 'abcDEF_-123') as Uint8Array;
    const msgs = [{ from: 'geraet-a', content, ageMs: 1 }] as never;
    expect(takeInviteReplies('alpha', msgs, 1_000_000).replies).toHaveLength(1); // control: it is a reply
    for (const bad of [Number.NaN, Infinity]) {
      const r = takeInviteReplies('alpha', msgs, bad);
      expect(r.replies).toEqual([]);
      expect(r.rest).toHaveLength(1);
    }
  });
});
