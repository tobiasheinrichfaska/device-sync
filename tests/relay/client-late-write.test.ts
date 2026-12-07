// A store write that the client gave up on (`timeout`) may still land later. The client reconciles:
// when such a write settles after a newer write was made, it writes what it now means the store to hold.
import { describe, expect, it } from 'vitest';
import { RelayClient, type CredentialStore } from '../../src/relay/index.ts';
import { ALPHA, BASE, mintProof, mulberry32, serverFor } from './helpers.ts';

const sleepMs = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
const T = 15;

function make(store: CredentialStore, server = serverFor()) {
  const client = new RelayClient({
    baseUrl: BASE,
    appId: ALPHA.app,
    origin: ALPHA.origin,
    fetch: server.fetch,
    store,
    clock: server.now,
    random: () => 0.5,
    sleep: () => Promise.resolve(),
    timeoutMs: T,
    backoffBaseMs: 1,
  });
  return { server, client };
}

describe('late landing of an abandoned store write', () => {
  it('a set that lands after forget() does not bring the credentials back', async () => {
    let value: string | undefined;
    let slow = true;
    let removes = 0;
    const store: CredentialStore = {
      get: () => value,
      set: (t) =>
        slow
          ? new Promise<void>((r) =>
              setTimeout(() => {
                value = t;
                r();
              }, 100),
            )
          : void (value = t),
      remove: () => {
        removes += 1;
        value = undefined;
      },
    };
    const { server, client } = make(store);
    const e = await client.enrol({ proof: await mintProof('alpha', server.now()) });
    expect(e.ok).toBe(false);
    slow = false;
    expect((await client.forget()).ok).toBe(true);
    expect(value).toBeUndefined();
    await sleepMs(250);
    expect(value).toBeUndefined();
    expect(removes).toBe(2); // the forget and one compensation
    expect(await client.state()).toBe('none');
    expect((await client.ping()).ok).toBe(false);
  });

  it('a set that lands after a newer enrolment does not replace its credentials', async () => {
    let value: string | undefined;
    let slow = true;
    const sets: string[] = [];
    const store: CredentialStore = {
      get: () => value,
      set: (t) => {
        sets.push(t);
        return slow
          ? new Promise<void>((r) =>
              setTimeout(() => {
                value = t;
                r();
              }, 100),
            )
          : void (value = t);
      },
      remove: () => void (value = undefined),
    };
    const { server, client } = make(store);
    await client.enrol({ proof: await mintProof('alpha', server.now()) });
    slow = false;
    const b = await client.enrol({ proof: await mintProof('alpha', server.now()) });
    expect(b.ok).toBe(true);
    await sleepMs(250);
    expect(value).toBe(sets[1]);
    expect((await client.ping()).ok).toBe(true);
    expect(sets.length).toBe(3); // A, B, one compensation of B
  });

  it('a late write with nothing newer is not compensated, and a rejected newer write is not wanted', async () => {
    let value: string | undefined;
    let n = 0;
    const store: CredentialStore = {
      get: () => value,
      set: (t) => {
        n += 1;
        if (n === 1) {
          return new Promise<void>((r) =>
            setTimeout(() => {
              value = t;
              r();
            }, 100),
          );
        }
        return Promise.reject(new Error('refused'));
      },
      remove: () => void (value = undefined),
    };
    const { server, client } = make(store);
    await client.enrol({ proof: await mintProof('alpha', server.now()) });
    await client.enrol({ proof: await mintProof('alpha', server.now()) }).catch(() => undefined);
    await sleepMs(250);
    expect(n).toBe(2); // no compensation: the newer write failed and means nothing
  });

  it('seeded schedules: after quiescence the store holds what the last returned write left', async () => {
    const unhandled: unknown[] = [];
    const onU = (r: unknown) => unhandled.push(r);
    process.on('unhandledRejection', onU);
    const bad: string[] = [];
    const seeds = 150;
    for (let seed = 1; seed <= seeds; seed++) {
      const rnd = mulberry32(seed);
      let value: string | undefined;
      let issued = 0;
      let landedIssue = -1;
      let newest: string | undefined;
      let compensate = false;
      const behave = () => {
        const x = rnd();
        if (x < 0.4) return { mode: 'now', d: 0 };
        if (x < 0.55) return { mode: 'delay', d: Math.floor(rnd() * T * 0.8) };
        if (x < 0.78) return { mode: 'late', d: Math.floor(T * (1.2 + rnd() * 3)) };
        if (x < 0.88) return { mode: 'reject', d: Math.floor(rnd() * T) };
        return { mode: 'never', d: 0 };
      };
      const write = (effect: string | undefined): Promise<void> => {
        const mine = issued++;
        // The write right after a stale landing is the client's compensation: it is let through (a
        // compensation is tried once, a store that refuses it too cannot be reconciled).
        const healthy = compensate;
        compensate = false;
        return run(() => {
          if (mine < landedIssue) compensate = true;
          else {
            landedIssue = mine;
            newest = effect;
          }
          value = effect;
        }, healthy);
      };
      const run = <V>(land: () => V, healthy = false): Promise<V> => {
        const b = healthy ? { mode: 'now', d: 0 } : behave();
        if (b.mode === 'now') return Promise.resolve(land());
        if (b.mode === 'never') return new Promise(() => undefined);
        return new Promise((res, rej) =>
          setTimeout(() => (b.mode === 'reject' ? rej(new Error('x')) : res(land())), b.d),
        );
      };
      const store: CredentialStore = {
        get: () => run(() => value),
        set: (t) => write(t),
        remove: () => write(undefined),
      };
      const { server, client } = make(store);
      let lastForget = -1;
      let lastEnrolStart = -1;
      const n = 6 + Math.floor(rnd() * 8);
      for (let i = 0; i < n; i++) {
        const k = rnd();
        if (k < 0.4) {
          lastEnrolStart = i;
          await client.enrol({ proof: await mintProof('alpha', server.now()) });
        } else if (k < 0.7) {
          const r = await client.forget();
          if (r.ok) lastForget = i;
        } else if (k < 0.85) await client.ping();
        else await client.state();
      }
      await sleepMs(T * 6);
      if (value !== newest) bad.push(`seed ${seed}: an older write landed last`);
      if (lastForget > lastEnrolStart && value !== undefined) bad.push(`seed ${seed}: forget lost`);
    }
    process.off('unhandledRejection', onU);
    expect(unhandled).toEqual([]);
    expect(bad).toEqual([]);
  }, 600000);
});
