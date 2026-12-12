// The limit of a device from its role and private flag, in whole days (the unit of `LockConfig.maxDays`).
// Pure; independent of the lock state. The package knows no role and no duration: the app passes them.

import { LOCK_LIMITS } from './state.ts';

export interface LockPolicyOptions {
  /** The limit in days of a device that no other rule covers. */
  readonly standardDays: number;
  /** The limit of a private device (shorter), if it differs from `standardDays`. */
  readonly privateDays?: number;
  /** Roles whose devices have NO limit (the answer is `null`: the app starts no lock for them), only while not private. */
  readonly noLimitRoles?: readonly string[];
  /** A longer limit for a role, instead of none (checked after `noLimitRoles`). */
  readonly roleDays?: Readonly<Record<string, number>>;
}

const isLimitDays = (n: unknown): n is number =>
  typeof n === 'number' && Number.isInteger(n) && n >= 1 && n <= LOCK_LIMITS.maxDaysCeiling;

/**
 * The policy: which limit (whole days, or `null` for none) a device gets from its role and private flag. A private
 * device never gets the exemption of its role (its limit is `privateDays` or the standard). Throws `RangeError`
 * for a limit that is not a whole number of days from 1 to 3650.
 */
export function lockPolicy(
  o: LockPolicyOptions,
): (device: { readonly role?: string; readonly private?: boolean }) => number | null {
  const all = [
    o.standardDays,
    ...(o.privateDays !== undefined ? [o.privateDays] : []),
    ...Object.values(o.roleDays ?? {}),
  ];
  for (const d of all) if (!isLimitDays(d)) throw new RangeError('limit out of bounds');
  const exempt = new Set(o.noLimitRoles ?? []);
  const own = new Map(Object.entries(o.roleDays ?? {}));
  return (device) => {
    if (device.private === true) return o.privateDays ?? o.standardDays;
    if (device.role !== undefined) {
      if (exempt.has(device.role)) return null;
      const d = own.get(device.role);
      if (d !== undefined) return d;
    }
    return o.standardDays;
  };
}
