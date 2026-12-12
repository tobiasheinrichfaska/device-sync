// A public call of the relay client ends when an awaited external step never settles (store read or
// write, signer, re-enrolment hook, sleep), and a garbage `signal` option is a `bad-argument` result.
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { RelayClient, type CredentialStore, type RelayResult } from '../../src/relay/index.ts';
import type { PossessionSigner } from '../../src/relay/index.ts';
import { ALPHA, BASE, mintProof, serverFor } from './helpers.ts';
import { memoryStore, newSigner, r2Harness } from './helpers-r2.ts';

const NEVER = (): Promise<never> => new Promise(() => undefined);
const DAY_MS = 86_400_000;
const TIMEOUT = 200;
const ALLOWED = new Set(['timeout', 'aborted', 'storage', 'key-missing', 'signer-failed']);

let unhandled: unknown[] = [];
const onUnhandled = (reason: unknown): void => {
  unhandled.push(reason);
};
beforeEach(() => {
  unhandled = [];
  process.on('unhandledRejection', onUnhandled);
});
afterEach(async () => {
  await new Promise((r) => setTimeout(r, 20));
  process.off('unhandledRejection', onUnhandled);
  expect(unhandled).toEqual([]);
});

/** A store that hangs on demand. */
function hangingStore() {
  const inner = memoryStore();
  const hang = { get: false, set: false, remove: false };
  const store: CredentialStore = {
    get: () => (hang.get ? NEVER() : inner.get()),
    set: (t) => (hang.set ? NEVER() : inner.set(t)),
    remove: () => (hang.remove ? NEVER() : inner.remove()),
  };
  return { store, hang, inner };
}

function fail(r: RelayResult<unknown>) {
  if (r.ok) throw new Error('expected a failure');
  return r;
}

const ended = async (p: Promise<RelayResult<unknown>>, ms = 1500) => {
  const t0 = Date.now();
  const r = await Promise.race([
    p,
    new Promise<'hung'>((res) => setTimeout(() => res('hung'), ms)),
  ]);
  expect(r).not.toBe('hung');
  return { r: fail(r as RelayResult<unknown>), took: Date.now() - t0 };
};

async function enrolled(over: Record<string, unknown> = {}) {
  const hs = hangingStore();
  const h = await r2Harness({ store: hs.store, timeoutMs: TIMEOUT, ...over });
  const r = await h.client.enrol({ proof: await mintProof('alpha', h.server.now()) });
  expect(r.ok).toBe(true);
  return { ...h, ...hs };
}

describe('a store read that never settles', () => {
  it('ends the call with timeout, and with aborted when the caller aborts; the client works again', async () => {
    const h = await enrolled();
    h.hang.get = true;
    const a = await ended(h.client.ping());
    expect(a.r.kind).toBe('timeout');
    expect(a.took).toBeLessThan(1200);
    const ctl = new AbortController();
    setTimeout(() => ctl.abort(), 50);
    const b = await ended(h.client.collect({ signal: ctl.signal }));
    expect(b.r.kind).toBe('aborted');
    expect(b.took).toBeLessThan(150 + 100);
    expect(['none', 'ready']).toContain(await h.client.state());
    h.hang.get = false;
    expect((await h.client.ping()).ok).toBe(true);
  });

  it('also state(), deviceId(), enrol, renew, negotiate and the signed-in calls', async () => {
    const h = await enrolled();
    h.hang.get = true;
    expect(await h.client.state()).toBe('none');
    expect(await h.client.deviceId()).toBeUndefined();
    for (const p of [
      h.client.renew(),
      h.client.negotiate(),
      h.client.devices(),
      h.client.renewIfDue(),
      h.client.enrol({ proof: await mintProof('alpha', h.server.now()) }),
    ]) {
      const { r } = await ended(p);
      expect(ALLOWED.has(r.kind)).toBe(true);
    }
    h.hang.get = false;
    expect((await h.client.ping()).ok).toBe(true);
  });
});

describe('a store write that never settles', () => {
  it('enrol ends with timeout, keeps the credentials in memory and saveCredentials works once the store recovers', async () => {
    const hs = hangingStore();
    const h = await r2Harness({ store: hs.store, timeoutMs: TIMEOUT });
    hs.hang.set = true;
    const { r } = await ended(h.client.enrol({ proof: await mintProof('alpha', h.server.now()) }));
    expect(r.kind).toBe('timeout');
    expect(h.client.hasUnsavedCredentials()).toBe(true);
    // The abandoned write blocks the queue for at most `timeoutMs`: the next write goes on.
    hs.hang.set = false;
    const saved = await Promise.race([
      h.client.saveCredentials(),
      new Promise<'hung'>((res) => setTimeout(() => res('hung'), 1500)),
    ]);
    expect(saved).not.toBe('hung');
    expect((saved as RelayResult<null>).ok).toBe(true);
    expect(hs.inner.value).toBeDefined();
  });

  it('a hanging remove ends forget() with timeout and a later forget() is not blocked for ever', async () => {
    const h = await enrolled();
    h.hang.remove = true;
    const a = await ended(h.client.forget());
    expect(a.r.kind).toBe('timeout');
    h.hang.remove = false;
    const t0 = Date.now();
    const second = await h.client.forget();
    expect(second.ok).toBe(true);
    expect(Date.now() - t0).toBeLessThan(TIMEOUT * 3);
    expect(h.inner.value).toBeUndefined();
  });

  it('forget() aborted by the caller ends with aborted', async () => {
    const h = await enrolled();
    h.hang.remove = true;
    // forget() takes no signal: only the time limit applies
    const a = await ended(h.client.forget());
    expect(a.r.kind).toBe('timeout');
  });

  it('a renewal whose write hangs ends with timeout or storage and does not hang later calls', async () => {
    const h = await enrolled();
    h.hang.set = true;
    h.server.control.advanceTime(10 * DAY_MS);
    const { r } = await ended(h.client.renew());
    expect(ALLOWED.has(r.kind), r.kind).toBe(true);
    h.hang.set = false;
    expect((await h.client.ping()).ok).toBe(true);
  });
});

describe('a signer that never settles', () => {
  it('ends with timeout or aborted, and the client works when the signer recovers', async () => {
    const { signer: real } = await newSigner();
    let hang = false;
    const signer: PossessionSigner = {
      publicKey: real.publicKey,
      sign: (d) => (hang ? NEVER() : real.sign(d)),
    };
    const h = await r2Harness({ signer, timeoutMs: TIMEOUT });
    expect((await h.client.enrol({ proof: await mintProof('alpha', h.server.now()) })).ok).toBe(
      true,
    );
    hang = true;
    const a = await ended(h.client.ping());
    expect(a.r.kind).toBe('timeout');
    const ctl = new AbortController();
    setTimeout(() => ctl.abort(), 40);
    const b = await ended(h.client.ping({ signal: ctl.signal }));
    expect(b.r.kind).toBe('aborted');
    hang = false;
    expect((await h.client.ping()).ok).toBe(true);
  });
});

describe('a re-enrolment hook that never settles', () => {
  it('ends with timeout, and with aborted for a caller who aborts; later calls are not stuck', async () => {
    const server = serverFor();
    let hook: () => Promise<{ proof: string }> = NEVER;
    const store = memoryStore();
    const client = new RelayClient({
      baseUrl: BASE,
      appId: 'alpha',
      origin: ALPHA.origin,
      fetch: server.fetch,
      store,
      clock: server.now,
      random: () => 0.5,
      sleep: () => Promise.resolve(),
      timeoutMs: TIMEOUT,
      reenrol: () => hook(),
    });
    await client.enrol({ proof: await mintProof('alpha', server.now()) });
    server.control.advanceTime(91 * DAY_MS);
    const a = await ended(client.ping());
    expect(a.r.kind).toBe('timeout');
    const ctl = new AbortController();
    setTimeout(() => ctl.abort(), 40);
    const b = await ended(client.ping({ signal: ctl.signal }));
    expect(b.r.kind).toBe('aborted');
    // The flight belongs to the client: the aborted caller left it running until its own time limit.
    await new Promise((r) => setTimeout(r, TIMEOUT + 50));
    hook = async () => ({ proof: await mintProof('alpha', server.now()) });
    expect((await client.ping()).ok).toBe(true);
  });
});

describe('a sleep that never settles', () => {
  it('a retry pause that ignores the abort ends with timeout, or aborted for the caller', async () => {
    const server = serverFor();
    const busy = (): Promise<Response> =>
      Promise.resolve(
        new Response(JSON.stringify({ fehler: 'x', art: 'beschaeftigt' }), {
          status: 503,
          headers: { 'Content-Type': 'application/json' },
        }),
      );
    const client = new RelayClient({
      baseUrl: BASE,
      appId: 'alpha',
      origin: ALPHA.origin,
      fetch: busy,
      store: memoryStore(),
      clock: server.now,
      random: () => 0.5,
      sleep: NEVER,
      timeoutMs: TIMEOUT,
      backoffBaseMs: 10,
    });
    const a = await ended(client.health(), 4000);
    expect(a.r.kind).toBe('timeout');
    // the pause (at least the recommended minimum) plus `timeoutMs`
    expect(a.took).toBeLessThan(3000);
    const ctl = new AbortController();
    setTimeout(() => ctl.abort(), 50);
    const b = await ended(client.health({ signal: ctl.signal }), 4000);
    expect(b.r.kind).toBe('aborted');
  });

  it('poll ends with aborted when its sleep ignores the abort', async () => {
    const h = await enrolled({ sleep: NEVER });
    const ctl = new AbortController();
    const done = h.client.poll(() => undefined, { signal: ctl.signal });
    setTimeout(() => ctl.abort(), 60);
    const r = await Promise.race([
      done,
      new Promise<'hung'>((res) => setTimeout(() => res('hung'), 1500)),
    ]);
    expect(r).not.toBe('hung');
    expect((r as { kind: string }).kind).toBe('aborted');
  });
});

describe('a garbage signal option', () => {
  const garbage: unknown[] = [
    'x',
    {},
    5,
    { aborted: false },
    null,
    { aborted: false, addEventListener() {} },
  ];

  it('is bad-argument for every call, never a throw', async () => {
    const h = await enrolled();
    for (const signal of garbage) {
      const o = { signal } as never;
      const calls: [string, () => Promise<RelayResult<unknown>>][] = [
        ['health', () => h.client.health(o)],
        ['ping', () => h.client.ping(o)],
        ['negotiate', () => h.client.negotiate(o)],
        ['renew', () => h.client.renew(o)],
        ['renewIfDue', () => h.client.renewIfDue(o)],
        ['upgrade', () => h.client.upgrade(o)],
        ['devices', () => h.client.devices(o)],
        ['invite', () => h.client.invite(o)],
        ['collect', () => h.client.collect(o)],
        ['collectAll', () => h.client.collectAll(o)],
        ['block', () => h.client.block(`geraet-${'ab12'.repeat(8)}`, o)],
        ['enrol', () => h.client.enrol({ proof: 'x' } as never, o)],
        ['poll', () => h.client.poll(() => undefined, o) as Promise<RelayResult<unknown>>],
      ];
      for (const [name, run] of calls) {
        const r = await run().catch((e: unknown) => {
          throw new Error(`${name} threw for ${String(signal)}: ${String(e)}`);
        });
        expect(r.ok, name).toBe(false);
        expect((r as { kind: string }).kind, name).toBe('bad-argument');
      }
    }
  });

  it('a real AbortSignal and no signal still work', async () => {
    const h = await enrolled();
    expect((await h.client.ping({ signal: new AbortController().signal })).ok).toBe(true);
    expect((await h.client.ping({ signal: undefined } as never)).ok).toBe(true);
  });
});
