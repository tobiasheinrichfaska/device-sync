// audit 55: on a `device` lock with `revive`, a counted contact does not lift a clock lock after the clock was
// corrected below the stored high-water mark; the lock holds until real time reaches `high` (docs/lock.md).
import { describe, expect, it } from 'vitest';
import { lockObserve, lockStatus, recordLockContact } from '../../src/lock/index.ts';
import { DAY_MS, PEER, start } from './helpers.ts';

describe('device lock with revive: clock set back below the high-water mark', () => {
  it('a counted contact does not lift the clock lock until the clock reaches high again', () => {
    let s = lockObserve(start({ ...PEER, revive: true }), 5 * DAY_MS);
    s = lockObserve(s, 1 * DAY_MS);
    expect(lockStatus(s, 1 * DAY_MS)).toMatchObject({ status: 'locked', reason: 'clock' });
    const r = recordLockContact(s, 'peer', 2 * DAY_MS, 2 * DAY_MS, { created: 2 * DAY_MS });
    if (!r.ok) throw new Error(r.reason);
    expect(lockStatus(r.state, 2 * DAY_MS)).toMatchObject({ status: 'locked', reason: 'clock' });
    expect(lockStatus(r.state, 4 * DAY_MS).status).toBe('locked');
    expect(lockStatus(r.state, 6 * DAY_MS).status).toBe('ok');
  });
});
