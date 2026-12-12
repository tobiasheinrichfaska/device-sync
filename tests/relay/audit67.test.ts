// audit 67: a retry hint of the kind is a floor; a low backoffCapMs bounds only the exponential part.
import { describe, expect, it } from 'vitest';
import { RelayClient, type CredentialStore, type FetchLike } from '../../src/relay/index.ts';
import { ALPHA, BASE, mintProof, serverFor } from './helpers.ts';

async function run(over: { backoffCapMs?: number }) {
  const server = serverFor();
  const sleeps: number[] = [];
  let n = 0;
  const raw: { v: string | undefined } = { v: undefined };
  const store: CredentialStore = {
    get: () => raw.v,
    set: (t: string) => {
      raw.v = t;
    },
    remove: () => {
      raw.v = undefined;
    },
  };
  const f: FetchLike = (u, i) => {
    if (u.endsWith('/ping') && ++n <= 2) {
      return Promise.resolve(
        new Response(JSON.stringify({ fehler: 'x', art: 'zu-viele-anfragen' }), {
          status: 429,
          headers: { 'Content-Type': 'application/json' },
        }),
      );
    }
    return server.fetch(u, i);
  };
  const client = new RelayClient({
    baseUrl: BASE,
    appId: ALPHA.app,
    origin: ALPHA.origin,
    fetch: f,
    store,
    clock: server.now,
    random: () => 0.5,
    sleep: (ms) => {
      sleeps.push(ms);
      return Promise.resolve();
    },
    ...over,
  });
  const e = await client.enrol({ proof: await mintProof('alpha', server.now()) });
  expect(e.ok).toBe(true);
  n = 0;
  const r = await client.ping();
  return { r, sleeps };
}

describe('relay audit 67', () => {
  it('a low backoffCapMs does not shorten the hint of the kind', async () => {
    const { r, sleeps } = await run({ backoffCapMs: 100 });
    expect(r.ok).toBe(true);
    expect(sleeps).toEqual([15_000, 15_000]);
  });
  it('the default cap behaves as before', async () => {
    const { sleeps } = await run({});
    expect(sleeps).toEqual([15_000, 15_000]);
  });
});
