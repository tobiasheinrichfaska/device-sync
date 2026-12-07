// `forget()` is never undone by an enrolment that was on its way, and an enrolment after `forget()`
// does not share the one from before it.
import { describe, expect, it } from 'vitest';
import { RelayClient, type FetchLike } from '../../src/relay/index.ts';
import { ALPHA, BASE, mintProof, mulberry32, serverFor } from './helpers.ts';

const flush = () => new Promise<void>((r) => setImmediate(r));

function gated() {
  const server = serverFor();
  let text: string | undefined;
  let getGate: Promise<void> | undefined;
  let getEntered: () => void = () => undefined;
  let getAt = 1;
  let gets = 0;
  let fetchGate: Promise<void> | undefined;
  const store = {
    get: async () => {
      const v = text;
      gets += 1;
      if (getGate && gets === getAt) {
        getEntered();
        await getGate;
      }
      return v;
    },
    set: (t: string) => {
      text = t;
    },
    remove: () => {
      text = undefined;
    },
  };
  const fetchFn: FetchLike = async (u, i) => {
    const r = await server.fetch(u, i);
    if (fetchGate) await fetchGate;
    return r;
  };
  const client = new RelayClient({
    baseUrl: BASE,
    appId: ALPHA.app,
    origin: ALPHA.origin,
    fetch: fetchFn,
    store,
    clock: server.now,
    random: () => 0.5,
    sleep: () => Promise.resolve(),
  });
  return {
    server,
    client,
    text: () => text,
    holdGets(nth = 1) {
      getAt = gets + nth;
      let release: () => void = () => undefined;
      getGate = new Promise<void>((r) => (release = r));
      const entered = new Promise<void>((r) => (getEntered = r));
      return { release, entered };
    },
    holdFetch() {
      let release: () => void = () => undefined;
      fetchGate = new Promise<void>((r) => (release = r));
      return release;
    },
  };
}

describe('forget() and an enrolment on its way', () => {
  it('a forget during the first store read stores nothing', async () => {
    const h = gated();
    const proof = await mintProof('alpha', h.server.now());
    const hold = h.holdGets();
    const p = h.client.enrol({ proof });
    await hold.entered;
    await h.client.forget();
    hold.release();
    const r = await p;
    expect(r.ok).toBe(false);
    expect(h.text()).toBeUndefined();
  });

  it('a forget during the baseline read stores nothing', async () => {
    const h = gated();
    const proof = await mintProof('alpha', h.server.now());
    const hold = h.holdGets(2);
    const p = h.client.enrol({ proof });
    await hold.entered;
    await h.client.forget();
    hold.release();
    const r = await p;
    expect(r.ok).toBe(false);
    expect(h.text()).toBeUndefined();
  });

  it('an enrolment after forget() runs its own and is stored', async () => {
    const h = gated();
    const release = h.holdFetch();
    const p1 = h.client.enrol({ proof: await mintProof('alpha', h.server.now()) });
    await flush();
    await h.client.forget();
    const p2 = h.client.enrol({ proof: await mintProof('alpha', h.server.now()) });
    release();
    const [r1, r2] = await Promise.all([p1, p2]);
    expect(r1.ok).toBe(false);
    expect(r2.ok).toBe(true);
    expect(h.text()).toBeDefined();
  });
});

describe('seeded interleavings with an asynchronous store', () => {
  it('a store that holds credentials at the end means an enrolment began after the last forget', async () => {
    for (let seed = 1; seed <= 600; seed++) {
      const rnd = mulberry32(seed);
      const server = serverFor();
      let text: string | undefined;
      const pending: (() => void)[] = [];
      const gate = () => new Promise<void>((r) => pending.push(r));
      // Effects at call time (transaction order), completion later.
      const store = {
        get: async () => {
          const v = text;
          await gate();
          return v;
        },
        set: async (t: string) => {
          text = t;
          await gate();
        },
        remove: async () => {
          text = undefined;
          await gate();
        },
      };
      const fetchFn: FetchLike = async (u, i) => {
        await gate();
        const r = await server.fetch(u, i);
        await gate();
        return r;
      };
      const client = new RelayClient({
        baseUrl: BASE,
        appId: ALPHA.app,
        origin: ALPHA.origin,
        fetch: fetchFn,
        store,
        clock: server.now,
        random: () => 0.5,
        sleep: () => Promise.resolve(),
      });
      server.control.advanceTime(70 * 86_400_000);
      const proofs: string[] = [];
      for (let i = 0; i < 8; i++) proofs.push(await mintProof('alpha', server.now()));
      let tick = 0;
      let lastForget = -1;
      let lastEnrol = -1;
      const ops: Promise<unknown>[] = [];
      const n = 3 + Math.floor(rnd() * 5);
      for (let i = 0; i < n; i++) {
        const kind = rnd() < 0.5 ? 'enrol' : rnd() < 0.7 ? 'forget' : 'ping';
        const delay = Math.floor(rnd() * 4);
        ops.push(
          (async () => {
            for (let j = 0; j < delay; j++) await gate();
            const t = ++tick;
            if (kind === 'forget') {
              lastForget = t;
              return client.forget();
            }
            if (kind === 'enrol') {
              lastEnrol = t;
              return client.enrol({ proof: proofs.pop()! });
            }
            return client.ping();
          })(),
        );
      }
      let done = false;
      void Promise.allSettled(ops).then(() => (done = true));
      let guard = 0;
      while (!done) {
        for (let i = 0; i < 6; i++) await flush();
        if (pending.length === 0) {
          if (++guard > 2000) throw new Error(`hang seed ${seed}`);
          continue;
        }
        guard = 0;
        pending.splice(Math.floor(rnd() * pending.length), 1)[0]!();
      }
      if (text !== undefined && lastForget >= 0 && lastEnrol < lastForget) {
        throw new Error(`credentials stored after a forget, seed ${seed}`);
      }
    }
  }, 120_000);
});
