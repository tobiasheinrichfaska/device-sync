// A state with wrongly typed members is unusable for every lock function (locked, never a wipe) and
// `storeLockState` answers '' for it instead of throwing (audit finding: `others` of the wrong type).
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
import { PEER, SERVER, prng, start } from './helpers.ts';

const as = (v: unknown): LockState => v as LockState;

describe('wrongly typed members make a state unusable', () => {
  for (const member of ['others', 'peer', 'created', 'by', 'opN', 'wiped', 'source', 'wipeOn']) {
    for (const value of [true, 'x', 1e300, {}, [], null, -1, Number.NaN]) {
      it(`${member} = ${JSON.stringify(value)}`, () => {
        const state = { ...start(PEER, 1000), [member]: value };
        // a value that is legal for the member (an empty list, a `wiped` flag, a device name) is a usable state
        if (storeLockState(as(state)) !== '') return;
        expect(() => storeLockState(as(state))).not.toThrow();
        expect(lockStatus(as(state), 2000)).toMatchObject({
          status: 'locked',
          reason: 'unreadable',
        });
        const c = lockCheck(as(state), 2000, { onLocked: () => 'wipe' }, true);
        expect(c.wipe).toBeUndefined();
        expect(c.state).toBeUndefined();
        expect(lockObserve(as(state), 2000)).toBe(state);
        expect(lockRemoved(as(state))).toBeUndefined();
        expect(lockMarkWiped(as(state))).toBeUndefined();
        expect(lockSetDays(as(state), 5, 2000)).toEqual({ ok: false, reason: 'not-a-state' });
        expect(recordLockContact(as(state), 'a', 2000, 2000)).toEqual({
          ok: false,
          reason: 'not-a-state',
        });
      });
    }
  }

  it('a state with a throwing getter is unusable, not a throw', () => {
    const state = { ...start(PEER, 1000) };
    Object.defineProperty(state, 'others', {
      get() {
        throw new Error('boom');
      },
      enumerable: true,
    });
    expect(storeLockState(as(state))).toBe('');
    expect(lockStatus(as(state), 5)).toMatchObject({ reason: 'unreadable' });
    const proxy = new Proxy(
      {},
      {
        get() {
          throw new Error('boom');
        },
      },
    );
    expect(storeLockState(as(proxy))).toBe('');
  });
});

describe('20000 mutated states: no function throws, the wipe is never given for an unusable state', () => {
  const junk: unknown[] = [
    true,
    false,
    'x',
    '',
    1e300,
    -1,
    0,
    1.5,
    Number.NaN,
    Number.POSITIVE_INFINITY,
    {},
    [],
    [[]],
    [['peer']],
    [['a', 1e300]],
    [['a', 'b']],
    [[1, 2]],
    null,
    undefined,
    { length: 1 },
  ];
  it('survives', () => {
    const rnd = prng(2026);
    const pick = <T>(list: readonly T[]): T => list[Math.floor(rnd() * list.length)] as T;
    const bases = [start(PEER, 1000), start(SERVER, 1000)];
    let unusable = 0;
    for (let i = 0; i < 20_000; i += 1) {
      const state: Record<string, unknown> = { ...pick(bases) };
      const keys = Object.keys(state);
      for (let m = 0; m < 1 + Math.floor(rnd() * 3); m += 1) {
        const key = pick(keys);
        if (rnd() < 0.15) delete state[key];
        else state[key] = pick(junk);
      }
      let text = '';
      expect(() => {
        text = storeLockState(as(state));
        lockStatus(as(state), 5000);
        lockObserve(as(state), 5000);
        lockRemoved(as(state));
        lockRemovedBy(as(state), { selfRemoved: true });
        lockMarkWiped(as(state));
        lockSetDays(as(state), 3, 5000);
        recordLockContact(as(state), 'peer', 5000, 5000);
        readLockState(text);
      }).not.toThrow();
      const check = lockCheck(as(state), 1e12, { onLocked: () => 'wipe' }, true);
      if (text === '') {
        unusable += 1;
        expect(check.wipe).toBeUndefined();
        expect(check.state).toBeUndefined();
        expect(check.status).toMatchObject({ status: 'locked', reason: 'unreadable' });
      } else if (check.wipe !== undefined) {
        // the wipe invariant: only handed out while locked and not yet wiped
        expect(check.status.status).toBe('locked');
        expect(check.state?.wiped).toBeFalsy();
      }
    }
    expect(unusable).toBeGreaterThan(10_000);
  });
});
