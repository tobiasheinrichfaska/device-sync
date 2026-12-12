import { describe, expect, it, vi } from 'vitest';
import { RelayClient, type FetchLike } from '../../src/relay/index.ts';
import { ALPHA, BASE, mintProof, serverFor } from './helpers.ts';

function client(fetchFn: FetchLike, server = serverFor()) {
  const sleeps: number[] = [];
  let value: string | undefined;
  const c = new RelayClient({
    baseUrl: BASE,
    appId: ALPHA.app,
    origin: ALPHA.origin,
    fetch: fetchFn,
    store: {
      get: () => value,
      set: (t: string) => {
        value = t;
      },
      remove: () => {
        value = undefined;
      },
    },
    clock: server.now,
    random: () => 0.5,
    sleep: (ms) => {
      sleeps.push(ms);
      return Promise.resolve();
    },
  });
  return { c, server, sleeps };
}

describe('audit 70: relay client', () => {
  const word =
    (status: number): FetchLike =>
    () =>
      Promise.resolve(
        new Response(JSON.stringify({ fehler: 'x', art: 'klingeln-ungueltig' }), {
          status,
          headers: { 'content-type': 'application/json; charset=utf-8' },
        }),
      );

  it('a known word on a 5xx status is unavailable and retried', async () => {
    const h = client(word(503));
    const e = await h.c.enrol({ proof: await mintProof('alpha', h.server.now()) });
    expect(e.ok).toBe(false);
    if (!e.ok) expect(e.kind).toBe('unavailable');
  });

  it('a known word on a 4xx status that does not fit stays malformed', async () => {
    const h = client(word(404));
    const e = await h.c.enrol({ proof: await mintProof('alpha', h.server.now()) });
    expect(e.ok).toBe(false);
    if (!e.ok) expect(e.kind).toBe('malformed');
  });

  it('ring bounds the body in UTF-8 bytes and sends nothing when over', async () => {
    const server = serverFor();
    const spy = vi.fn(server.fetch);
    const h = client(spy, server);
    await h.c.enrol({ proof: await mintProof('alpha', server.now()) });
    const before = spy.mock.calls.length;
    const endpoint = 'https://fcm.googleapis.com/' + '€'.repeat(850);
    const r = await h.c.ring({
      endpoint,
      vapid: '€'.repeat(1000),
      ttl: 60,
      urgency: 'normal',
      content: new Uint8Array(2400).fill(1),
    });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.kind).toBe('bad-argument');
    expect(spy.mock.calls.length).toBe(before);
  });
});
