import { describe, expect, it } from 'vitest';
import {
  lockCheck,
  lockMarkWiped,
  lockObserve,
  lockRemoved,
  lockRemovedBy,
  lockSetDays,
  lockStatus,
  readLockState,
  recordLockContact,
  storeLockState,
  type LockState,
} from '../../src/lock/index.ts';
import { PEER, start } from './helpers.ts';

const bad: unknown[] = [undefined, null, {}, [], 'x', 1, { v: 1 }];
const as = (v: unknown): LockState => v as LockState;

describe('every lock function that takes a state handles a missing or foreign value', () => {
  for (const v of bad) {
    it(`input ${JSON.stringify(v) ?? 'undefined'}`, () => {
      expect(lockRemoved(as(v))).toBeUndefined();
      expect(lockMarkWiped(as(v))).toBeUndefined();
      expect(lockRemovedBy(as(v), { selfRemoved: true })).toBeUndefined();
      expect(lockRemovedBy(as(v), undefined)).toBeUndefined();
      expect(lockObserve(as(v), 1000)).toBe(v);
      expect(lockStatus(as(v), 1000)).toMatchObject({ status: 'locked', reason: 'unreadable' });
      const c = lockCheck(as(v), 1000, { onLocked: () => 'wipe' });
      expect(c.status.reason).toBe('unreadable');
      expect(c.state).toBeUndefined();
      expect(c.wipe).toBeUndefined();
      expect(recordLockContact(as(v), 'a', 1, 1)).toEqual({ ok: false, reason: 'not-a-state' });
      expect(lockSetDays(as(v), 5, 2)).toEqual({ ok: false, reason: 'not-a-state' });
      const text = storeLockState(as(v));
      expect(readLockState(text)).toBeUndefined();
    });
  }
});

describe('recordLockContact checks the state before it looks at info', () => {
  it('an unusable state with a null info is not-a-state, not a TypeError', () => {
    for (const v of bad) {
      expect(recordLockContact(as(v), 'a', 1, 1, null as never)).toEqual({
        ok: false,
        reason: 'not-a-state',
      });
    }
  });
  it('a usable state with a malformed info is bad-input', () => {
    const st = start(PEER, 1000);
    for (const info of [null, 7, 'x']) {
      expect(recordLockContact(st, 'peer', 1000, 1000, info as never)).toEqual({
        ok: false,
        reason: 'bad-input',
      });
    }
  });
});
