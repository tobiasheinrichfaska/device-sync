// Audit 87 (lock): the `wiped` mark was never cleared, so a second lock cycle handed out no wipe.
import { describe, expect, it } from 'vitest';
import { lockCheck, lockMarkWiped, recordLockContact } from '../../src/lock/index.ts';
import { DAY_MS, PEER, start } from './helpers.ts';

const onLocked = (i: { reason: string }) => ({ erase: ['all'], why: i.reason });

describe('a lifted lock starts a new wipe cycle', () => {
  it('revive: expired, wiped, revived, expired again hands the wipe out again', () => {
    const s = start({ ...PEER, revive: true });
    const first = lockCheck(s, 11 * DAY_MS, { onLocked });
    expect(first.wipe).toBeDefined();
    const wiped = lockMarkWiped(first.state);
    expect(lockCheck(wiped, 11 * DAY_MS, { onLocked }).wipe).toBeUndefined();
    const r = recordLockContact(wiped, 'peer', 12 * DAY_MS, 12 * DAY_MS, {});
    if (!r.ok || !r.counted) throw new Error('contact not counted');
    expect(r.state.wiped).toBe(false);
    expect(lockCheck(r.state, 30 * DAY_MS, { onLocked }).wipe).toBeDefined();
  });
});
