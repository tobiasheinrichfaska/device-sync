// Threat-model audit findings of the lock layer: unreadable state, replayed server answer, far-ahead server time.
import { describe, expect, it, vi } from 'vitest';
import {
  DAY_MS,
  applyLockOrder,
  lockCheck,
  lockObserve,
  lockSetDays,
  lockStatus,
  readLockState,
  recordLockContact,
  signLockOrder,
} from '../../src/lock/index.ts';
import { APP, OP, PEER, SELF, SERVER, operatorKeys, start } from './helpers.ts';

describe('an unreadable lock state counts as locked and never throws', () => {
  it('readLockState gives undefined and every function answers locked / not-a-state', () => {
    for (const text of ['garbage', '', '{}', '{"v":1}', 5, null, undefined]) {
      const state = readLockState(text);
      expect(state).toBeUndefined();
      for (const now of [0, DAY_MS, Number.NaN]) {
        expect(lockStatus(state, now)).toMatchObject({
          status: 'locked',
          reason: 'unreadable',
          daysLeft: 0,
          msLeft: 0,
        });
      }
    }
    for (const bad of [undefined, null, 5, 'x', {}, { v: 1 }] as never[]) {
      expect(lockStatus(bad, 0).reason).toBe('unreadable');
      expect(lockCheck(bad, 0).status.reason).toBe('unreadable');
      expect(lockCheck(bad, 0).state).toBeUndefined();
      expect(lockObserve(bad, 5)).toBe(bad);
      expect(recordLockContact(bad, 'peer', 1)).toEqual({ ok: false, reason: 'not-a-state' });
      expect(lockSetDays(bad, 5, 3)).toEqual({ ok: false, reason: 'not-a-state' });
    }
  });
  it('the wipe instruction of an unreadable state is never handed out, not even at a contact', () => {
    const onLocked = vi.fn(() => 'erase');
    for (const bad of [undefined, readLockState('garbage')]) {
      for (const atContact of [false, true]) {
        const r = lockCheck(bad, 0, { onLocked }, atContact);
        expect(r.status).toMatchObject({ status: 'locked', reason: 'unreadable' });
        expect(r.wipe).toBeUndefined();
      }
    }
    expect(onLocked).not.toHaveBeenCalled();
  });
  it('a usable state is unchanged', () => {
    const s = start(PEER);
    expect(lockStatus(s, DAY_MS).status).toBe('ok');
    expect(lockCheck(s, DAY_MS).state).toBeDefined();
  });
  it('applyLockOrder with a missing state is not-a-state', async () => {
    const k = await operatorKeys();
    const o = await signLockOrder({
      appId: APP,
      from: OP,
      to: SELF,
      op: 'lock',
      n: 5,
      privateKey: k.signing.privateKey,
    });
    if (!o.ok) throw new Error('sign');
    const r = await applyLockOrder(undefined as never, o.text, {
      appId: APP,
      self: SELF,
      keys: () => k.signing.publicKey,
      mayOperate: () => true,
    });
    expect(r).toEqual({ ok: false, reason: 'not-a-state' });
  });
});

describe('a replayed server answer renews nothing', () => {
  it('the same server time again does not move the deadline', () => {
    let s = start(SERVER, 0, 0);
    const r1 = recordLockContact(s, 'server', 5 * DAY_MS + 5_000, 5 * DAY_MS);
    if (!r1.ok) throw new Error(r1.reason);
    expect(r1.counted).toBe(true);
    s = r1.state;
    // replay of that same answer at day 14: old code renewed here
    const r2 = recordLockContact(s, 'server', 5 * DAY_MS + 5_000, 5.5 * DAY_MS);
    expect(r2).toMatchObject({ ok: true, counted: false, why: 'old' });
    if (r2.ok) expect(r2.state.local).toBe(5 * DAY_MS);
    // much later it is refused outright as stale
    expect(recordLockContact(s, 'server', 5 * DAY_MS + 5_000, 14 * DAY_MS)).toEqual({
      ok: false,
      reason: 'time-stale',
    });
    expect(lockStatus(s, 16 * DAY_MS).status).toBe('locked');
  });
  it('a newer answer still counts, an older one is still refused', () => {
    const s = start(SERVER, 1000, 1000);
    expect(recordLockContact(s, 'server', 1001, 1500)).toMatchObject({ ok: true, counted: true });
    expect(recordLockContact(s, 'server', 999, 1500)).toEqual({
      ok: false,
      reason: 'time-went-back',
    });
  });
});

describe('a far-ahead server time cannot pin the lock', () => {
  it('+400 days is refused as time-ahead and later genuine answers still count', () => {
    const s = start(SERVER, 0, 0);
    const bad = recordLockContact(s, 'server', 400 * DAY_MS, 2 * DAY_MS);
    expect(bad).toEqual({ ok: false, reason: 'time-ahead' });
    const good = recordLockContact(s, 'server', 2 * DAY_MS, 2 * DAY_MS);
    expect(good).toMatchObject({ ok: true, counted: true });
  });
  it('the allowance is a day beyond the elapsed device time; skewMs widens it', () => {
    const s = start(SERVER, 0, 0);
    expect(recordLockContact(s, 'server', 3 * DAY_MS, 2 * DAY_MS).ok).toBe(true);
    expect(recordLockContact(s, 'server', 3 * DAY_MS + 1, 2 * DAY_MS)).toEqual({
      ok: false,
      reason: 'time-ahead',
    });
    const wide = start({ ...SERVER, skewMs: 5 * DAY_MS }, 0, 0);
    expect(recordLockContact(wide, 'server', 7 * DAY_MS, 2 * DAY_MS).ok).toBe(true);
  });
});

describe('a stale genuine server answer cannot renew the deadline', () => {
  it('an answer a day of server time behind 9.9 days of device time is time-stale', () => {
    const s = start(SERVER, 0, 0);
    expect(recordLockContact(s, 'server', 1 * DAY_MS, 9.9 * DAY_MS)).toEqual({
      ok: false,
      reason: 'time-stale',
    });
  });
  it('boundary: exactly a day behind is accepted, one unit more is refused; skewMs widens it', () => {
    const s = start(SERVER, 0, 0);
    expect(recordLockContact(s, 'server', 1 * DAY_MS, 2 * DAY_MS).ok).toBe(true);
    expect(recordLockContact(s, 'server', 1 * DAY_MS - 1, 2 * DAY_MS)).toEqual({
      ok: false,
      reason: 'time-stale',
    });
    const wide = start({ ...SERVER, skewMs: 5 * DAY_MS }, 0, 0);
    expect(recordLockContact(wide, 'server', 1, 5 * DAY_MS).ok).toBe(true);
  });
  it('an honest server clock a little slow is still accepted', () => {
    const s = start(SERVER, 0, 0);
    const r = recordLockContact(s, 'server', 8.5 * DAY_MS, 9 * DAY_MS);
    expect(r).toMatchObject({ ok: true, counted: true });
  });
});

describe('a fixed forward clock jump does not make genuine answers stale', () => {
  const REVIVE = { ...SERVER, revive: true };
  it('after the jump is set right again a genuine answer is counted and revives', () => {
    const s0 = start(REVIVE, 0, 0);
    // the clock jumps 30 days ahead for a moment: high stays inflated
    const jumped = lockObserve(s0, 30 * DAY_MS);
    // set right again: one day of real time since the contact
    const back = lockObserve(jumped, 1 * DAY_MS);
    expect(back.clock).toBe(true);
    const r = recordLockContact(back, 'server', 1 * DAY_MS, 1 * DAY_MS);
    expect(r).toMatchObject({ ok: true, counted: true });
    if (r.ok) expect(r.state.clock).toBe(false);
  });
  it('the stale-replay attack stays refused, with or without revive, also after a jump', () => {
    for (const cfg of [SERVER, REVIVE]) {
      const s = start(cfg, 0, 0);
      expect(recordLockContact(s, 'server', 1 * DAY_MS, 9.9 * DAY_MS)).toEqual({
        ok: false,
        reason: 'time-stale',
      });
      const jumped = lockObserve(s, 30 * DAY_MS);
      // real device clock 9.9 days after the contact, an answer a day old
      expect(recordLockContact(jumped, 'server', 1 * DAY_MS, 9.9 * DAY_MS)).toEqual({
        ok: false,
        reason: 'time-stale',
      });
    }
  });
  it('boundary after a jump: exactly a day behind the observed clock is accepted, one unit more refused', () => {
    const jumped = lockObserve(start(REVIVE, 0, 0), 30 * DAY_MS);
    expect(recordLockContact(jumped, 'server', 1 * DAY_MS, 2 * DAY_MS).ok).toBe(true);
    expect(recordLockContact(jumped, 'server', 1 * DAY_MS - 1, 2 * DAY_MS)).toEqual({
      ok: false,
      reason: 'time-stale',
    });
  });
});
