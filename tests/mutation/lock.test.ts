// Written after hand-rolled mutation testing: the clock-guard boundary (`slackMs`) was not pinned
// down from either side, so `<` could become `<=` unnoticed.
import { describe, expect, it } from 'vitest';
import { lockObserve, lockStatus } from '../../src/lock/index.ts';
import { PEER, start } from '../lock/helpers.ts';

const SLACK = 600_000;
const HIGH = 3_600_000;

describe('lock clock guard boundary', () => {
  const seen = lockObserve(start({ ...PEER, slackMs: SLACK }, 0), HIGH);

  it('the highest clock is remembered', () => {
    expect(seen.high).toBe(HIGH);
  });

  it('exactly the slack behind the highest clock is still fine', () => {
    expect(lockStatus(seen, HIGH - SLACK).status).not.toBe('locked');
    expect(lockObserve(seen, HIGH - SLACK).clock).toBe(false);
  });

  it('one millisecond more is the clock lock', () => {
    const s = lockStatus(seen, HIGH - SLACK - 1);
    expect(s.status).toBe('locked');
    expect(s.reason).toBe('clock');
    expect(lockObserve(seen, HIGH - SLACK - 1).clock).toBe(true);
  });
});
