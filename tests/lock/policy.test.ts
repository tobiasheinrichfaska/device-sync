import { describe, expect, it } from 'vitest';
import { LOCK_LIMITS, lockPolicy } from '../../src/lock/index.ts';

describe('lockPolicy', () => {
  const policy = lockPolicy({
    standardDays: 10,
    privateDays: 3,
    noLimitRoles: ['office'],
    roleDays: { lead: 30 },
  });
  it('gives each device its limit from role and private flag', () => {
    expect(policy({ role: 'member' })).toBe(10);
    expect(policy({})).toBe(10);
    expect(policy({ role: 'lead' })).toBe(30);
    expect(policy({ role: 'office' })).toBeNull();
    expect(policy({ role: 'member', private: true })).toBe(3);
  });
  it('never gives a private device the exemption of its role', () => {
    expect(policy({ role: 'office', private: true })).toBe(3);
    expect(policy({ role: 'lead', private: true })).toBe(3);
  });
  it('a private device without its own limit gets the standard', () => {
    expect(
      lockPolicy({ standardDays: 5, noLimitRoles: ['office'] })({ role: 'office', private: true }),
    ).toBe(5);
  });
  it('refuses limits out of bounds', () => {
    const max = LOCK_LIMITS.maxDaysCeiling;
    expect(lockPolicy({ standardDays: max })({})).toBe(max);
    for (const bad of [0, -1, 1.5, Number.NaN, max + 1])
      expect(() => lockPolicy({ standardDays: bad })).toThrow(RangeError);
    expect(() => lockPolicy({ standardDays: 5, privateDays: 0 })).toThrow(RangeError);
    expect(() => lockPolicy({ standardDays: 5, roleDays: { x: 0 } })).toThrow(RangeError);
  });
});
