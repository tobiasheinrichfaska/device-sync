// Audit regressions: a far-future `created` and a missing `created` must not spoil the replay guard;
// an order counter far ahead of the operator's clock must not ratchet `opN`.
import { describe, expect, it } from 'vitest';
import {
  applyLockOrder,
  lockObserve,
  lockStart,
  lockStatus,
  recordLockContact,
  signLockOrder,
} from '../../src/lock/index.ts';
import { APP, DAY_MS, OP, PEER, SELF, operatorKeys, start } from './helpers.ts';

describe('contact: created is bounded and the memory survives a contact without it', () => {
  it('a created far in the future is not counted and does not poison later contacts', () => {
    const s = start({ ...PEER, revive: true });
    const bad = recordLockContact(s, 'peer', DAY_MS, DAY_MS, { created: Number.MAX_SAFE_INTEGER });
    expect(bad).toMatchObject({ ok: true, counted: false, why: 'created-in-future' });
    const good = recordLockContact(s, 'peer', 2 * DAY_MS, 2 * DAY_MS, { created: 2 * DAY_MS });
    expect(good).toMatchObject({ ok: true, counted: true });
  });
  it('a contact without created keeps the replay guard', () => {
    let s = start(PEER);
    const a = recordLockContact(s, 'peer', DAY_MS, DAY_MS, { created: DAY_MS });
    if (!a.ok) throw new Error(a.reason);
    s = a.state;
    const b = recordLockContact(s, 'peer', 2 * DAY_MS, 2 * DAY_MS, {});
    if (!b.ok) throw new Error(b.reason);
    expect(b.state.created).toBe(DAY_MS);
    expect(
      recordLockContact(b.state, 'peer', 3 * DAY_MS, 3 * DAY_MS, { created: DAY_MS }),
    ).toMatchObject({
      counted: false,
      why: 'old',
    });
  });
});

describe('orders: the counter is bounded', () => {
  it('a counter far beyond the operator clock is refused and does not block the real unlock', async () => {
    const k = await operatorKeys();
    const sign = async (op: 'lock' | 'unlock', n: number): Promise<string> => {
      const r = await signLockOrder({
        appId: APP,
        from: OP,
        to: SELF,
        op,
        n,
        privateKey: k.signing.privateKey,
      });
      if (!r.ok) throw new Error(r.reason);
      return r.text;
    };
    const now = 1_700_000_000_000;
    const p = {
      appId: APP,
      self: SELF,
      keys: () => k.signing.publicKey,
      mayOperate: (d: string) => d === OP,
      now,
    };
    const s0 = start(PEER);
    const evil = await applyLockOrder(s0, await sign('lock', Number.MAX_SAFE_INTEGER), p);
    expect(evil).toMatchObject({ ok: false, reason: 'counter-ahead' });
    const real = await applyLockOrder(s0, await sign('lock', now), p);
    if (!real.ok) throw new Error(real.reason);
    const un = await applyLockOrder(real.state, await sign('unlock', now + 1), p);
    if (!un.ok) throw new Error(un.reason);
    expect(lockStatus(un.state, 0).status).toBe('ok');
  });
  it('without a clock a hard ceiling still holds', async () => {
    const k = await operatorKeys();
    const r = await signLockOrder({
      appId: APP,
      from: OP,
      to: SELF,
      op: 'lock',
      n: Number.MAX_SAFE_INTEGER,
      privateKey: k.signing.privateKey,
    });
    if (!r.ok) throw new Error(r.reason);
    const a = await applyLockOrder(start(PEER), r.text, {
      appId: APP,
      self: SELF,
      keys: () => k.signing.publicKey,
      mayOperate: () => true,
    });
    expect(a).toMatchObject({ ok: false, reason: 'counter-ahead' });
  });
  it('a clock that is not a finite number fails closed instead of skipping the ahead check', async () => {
    const k = await operatorKeys();
    const r = await signLockOrder({
      appId: APP,
      from: OP,
      to: SELF,
      op: 'lock',
      n: 70_000_000_000_000, // below the hard ceiling 2^47, far ahead of any real clock
      privateKey: k.signing.privateKey,
    });
    if (!r.ok) throw new Error(r.reason);
    for (const now of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
      const a = await applyLockOrder(start(PEER), r.text, {
        appId: APP,
        self: SELF,
        keys: () => k.signing.publicKey,
        mayOperate: () => true,
        now,
      });
      expect(a).toMatchObject({ ok: false, reason: 'bad-input' });
    }
  });
});

describe('a counted server answer restores a lock after a corrected forward clock jump', () => {
  it('revive: the clock guard restarts from the real reading, replays stay refused', () => {
    let t = 1e12;
    const cfg = { source: 'srv', kind: 'remote', maxDays: 30, warnDays: 20, revive: true } as const;
    const started = lockStart(cfg, t, t);
    if (!started.ok) throw new Error(started.reason);
    let s = started.state;
    t += DAY_MS;
    s = lockObserve(s, t + 40 * DAY_MS); // the clock was 40 days ahead for a moment, the app looked
    t += DAY_MS; // corrected
    expect(lockStatus(s, t)).toMatchObject({ status: 'locked', reason: 'clock' });
    const r = recordLockContact(s, 'srv', t, t);
    if (!r.ok) throw new Error(r.reason);
    expect(r.counted).toBe(true);
    expect(lockStatus(r.state, t).status).toBe('ok');
    expect(lockStatus(lockObserve(r.state, t + 10 * DAY_MS), t + 10 * DAY_MS).status).toBe('ok');
    // the same (old) answer again renews nothing, a stale one is refused
    expect(recordLockContact(r.state, 'srv', t, t)).toMatchObject({ counted: false, why: 'old' });
    expect(recordLockContact(r.state, 'srv', t, t + 3 * DAY_MS)).toMatchObject({
      ok: false,
      reason: 'time-stale',
    });
  });
  it('a held-back old answer delivered after the clock was set back is refused', () => {
    const t = 1e12;
    const cfg = { source: 'srv', kind: 'remote', maxDays: 30, warnDays: 20, revive: true } as const;
    const started = lockStart(cfg, t, t);
    if (!started.ok) throw new Error(started.reason);
    const s = lockObserve(started.state, t + 25 * DAY_MS); // real day 25, the app looked
    const back = t - 35 * DAY_MS; // clock set back 60 days
    expect(lockStatus(lockObserve(s, back), back)).toMatchObject({ reason: 'clock' });
    expect(recordLockContact(s, 'srv', t + DAY_MS, back)).toMatchObject({
      ok: false,
      reason: 'time-stale',
    });
    // a fresh answer (server time near the observed day 25) still restores a revive lock
    const fresh = recordLockContact(s, 'srv', t + 25 * DAY_MS, back);
    expect(fresh).toMatchObject({ ok: true, counted: true });
  });
});

describe('contact from another source observes the clock', () => {
  it('records a set-back clock', () => {
    const s = start(PEER, 10 * DAY_MS);
    const r = recordLockContact(s, 'other', 7 * DAY_MS, 7 * DAY_MS);
    if (!r.ok) throw new Error(r.reason);
    expect(r.counted).toBe(false);
    expect(r.state.clock).toBe(true);
  });
});
