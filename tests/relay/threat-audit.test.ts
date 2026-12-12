// Threat-model audit: what ONE forged relay answer does to the client (documented in docs/threat-model.md,
// section 4.5). These tests pin the behaviour; they are not a defence.
import { describe, expect, it, vi } from 'vitest';
import type { FetchLike } from '../../src/relay/index.ts';
import { ALPHA, mintProof } from './helpers.ts';
import { r2Harness } from './helpers-r2.ts';

const forged =
  (status: number, art: string): FetchLike =>
  () =>
    Promise.resolve(
      new Response(JSON.stringify({ fehler: 'x', art }), {
        status,
        headers: { 'Content-Type': 'application/json' },
      }),
    );

describe('one forged answer', () => {
  it('a forged 403 `gesperrt` stores the blocked mark, fires onBlocked, and the mark stays after the relay is honest again until forget()', async () => {
    let evil = false;
    const onBlocked = vi.fn();
    const h = await r2Harness(
      { onBlocked },
      undefined,
      (inner) => (url, init) => (evil ? forged(403, 'gesperrt')(url, init) : inner(url, init)),
    );
    expect((await h.client.enrol({ proof: await mintProof(ALPHA.app, h.server.now()) })).ok).toBe(
      true,
    );
    expect((await h.client.ping()).ok).toBe(true);
    evil = true;
    await h.client.ping();
    evil = false; // the relay is honest again
    expect(onBlocked).toHaveBeenCalledTimes(1);
    expect(await h.client.state()).toBe('blocked');
    for (let i = 0; i < 3; i += 1) {
      const r = await h.client.ping();
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.kind).toBe('blocked-mark');
    }
    // the app's remedy: forget() and enrol again (a really blocked device is refused by the relay then)
    expect((await h.client.forget()).ok).toBe(true);
    expect(await h.client.state()).toBe('none');
    expect((await h.client.enrol({ proof: await mintProof(ALPHA.app, h.server.now()) })).ok).toBe(
      true,
    );
    expect((await h.client.ping()).ok).toBe(true);
  });

  it('a forged `zugang-abgelaufen` runs the re-enrolment hook (once per call) although the access is good', async () => {
    let evil = false;
    const hook = vi.fn(async () => ({ proof: await mintProof(ALPHA.app, h.server.now()) }));
    const h = await r2Harness({ reenrol: hook }, undefined, (inner) => {
      let n = 0;
      return (url, init) => {
        if (evil && n++ === 0) return forged(401, 'zugang-abgelaufen')(url, init);
        return inner(url, init);
      };
    });
    await h.client.enrol({ proof: await mintProof(ALPHA.app, h.server.now()) });
    const first = await h.client.deviceId();
    evil = true;
    expect((await h.client.ping()).ok).toBe(true);
    expect(hook).toHaveBeenCalledTimes(1);
    expect(await h.client.deviceId()).not.toBe(first); // a new device id at the relay
  });
});
