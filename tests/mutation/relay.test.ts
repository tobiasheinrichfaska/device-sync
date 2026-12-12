// Written after hand-rolled mutation testing of the relay client: the re-enrolment hook is used at
// most once per call. A relay that keeps answering "access expired" (even right after a good
// enrolment) must not make the client enrol again and again.
import { describe, expect, it, vi } from 'vitest';
import { RelayClient, type CredentialStore, type FetchLike } from '../../src/relay/index.ts';
import { ENDPOINTS } from '../../src/relay/limits.ts';
import { ALPHA, BASE, mintProof, serverFor } from '../relay/helpers.ts';

function memoryStore(): CredentialStore & { value: string | undefined } {
  const s = {
    value: undefined as string | undefined,
    get: () => s.value,
    set: (t: string) => {
      s.value = t;
    },
    remove: () => {
      s.value = undefined;
    },
  };
  return s;
}

describe('re-enrolment is tried once per call', () => {
  it('a relay that refuses every access as expired costs one re-enrolment, not a loop', async () => {
    const server = serverFor();
    let enrolments = 0;
    let requests = 0;
    const fetchFn: FetchLike = (url, init) => {
      requests += 1;
      // a safety stop: a client that loops is ended here instead of hanging the test run
      if (requests > 40) return Promise.reject(new Error('too many requests'));
      if (url.endsWith(`/v1/${ENDPOINTS.enrol}`)) {
        enrolments += 1;
        return server.fetch(url, init);
      }
      return Promise.resolve(
        new Response(JSON.stringify({ fehler: 'x', art: 'zugang-abgelaufen' }), {
          status: 401,
          headers: { 'Content-Type': 'application/json' },
        }),
      );
    };
    const reenrol = vi.fn(async () => ({ proof: await mintProof('alpha', server.now()) }));
    const client = new RelayClient({
      baseUrl: BASE,
      appId: ALPHA.app,
      origin: ALPHA.origin,
      fetch: fetchFn,
      store: memoryStore(),
      clock: server.now,
      sleep: () => Promise.resolve(),
      reenrol,
    });
    expect((await client.enrol({ proof: await mintProof('alpha', server.now()) })).ok).toBe(true);
    expect(enrolments).toBe(1);
    const r = await client.ping();
    expect(r.ok).toBe(false);
    expect(r.ok === false && r.class).toBe('reenrol');
    expect(reenrol).toHaveBeenCalledTimes(1);
    expect(enrolments).toBe(2);
    expect(requests).toBeLessThan(10);
  });
});
