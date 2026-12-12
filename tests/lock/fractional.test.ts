// A fractional clock reading (performance.timeOrigin + performance.now()) is a usable time.
import { describe, expect, it } from 'vitest';
import {
  lockCheck,
  lockObserve,
  lockSetDays,
  lockStart,
  lockStatus,
  recordLockContact,
} from '../../src/lock/index.ts';
import { DAY_MS, PEER, start } from './helpers.ts';

describe('fractional clock readings', () => {
  const T = 1_800_000_000_000;
  it('lockStatus and lockCheck do not lock an honest device', () => {
    const s = start(PEER);
    const now = s.local + 1000.7;
    expect(lockStatus(s, now)).toMatchObject({ status: 'ok' });
    expect(lockStatus(s, now)).toEqual(lockStatus(s, Math.floor(now)));
    const c = lockCheck(s, now, {});
    expect(c.status.status).toBe('ok');
    expect(lockObserve(s, now).high).toBe(Math.floor(now));
  });
  it('lockStart, contacts and lockSetDays floor', () => {
    const r = lockStart(
      { source: 'device', kind: 'device', maxDays: 10, warnDays: 7 } as never,
      T + 0.5,
    );
    if (!r.ok) throw new Error(r.reason);
    expect(r.state.local).toBe(T);
    const c = recordLockContact(r.state, 'device', T + DAY_MS + 0.9);
    expect(c).toMatchObject({ ok: true, counted: true });
    const d = lockSetDays(r.state, 20, 10, T + 5.5);
    expect(d.ok).toBe(true);
  });
  it('NaN, infinity, negative and unsafe readings stay refused', () => {
    const s = start(PEER);
    for (const bad of [NaN, Infinity, -Infinity, -0.5, 1e300, 2 ** 53]) {
      expect(lockStatus(s, bad).status).toBe('locked');
      expect(lockObserve(s, bad)).toBe(s);
      expect(recordLockContact(s, s.source, bad, bad)).toMatchObject({ ok: false });
    }
  });
});
