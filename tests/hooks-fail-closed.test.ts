// Every app hook that gates a decision fails closed: only exactly `true` allows. A throw, a Promise or other
// thenable (also one whose `then` rejects, returns a rejected Promise or throws) and any other value refuse,
// and no rejection is left unhandled.
import { beforeAll, describe, expect, it } from 'vitest';
import { allowsOnly, swallowThenable } from '../src/core/hook.ts';
import { generateDeviceKeys } from '../src/core/index.ts';
import {
  approveChange,
  emptyReplica,
  insertSignatures,
  merge,
  mergeApproved,
  missingFor,
  parseChange,
  readChanges,
  reviewRequests,
  signOwnChanges,
  write,
  type Change,
  type KeySource,
  type Replica,
  type ReviewConfig,
} from '../src/log/index.ts';
import { applyReceipts, EMPTY_MAILBOX } from '../src/post/index.ts';
import { createInvitation, type DeviceEntry, type Voucher } from '../src/trust/index.ts';
import { dev } from './trust/helpers.ts';
import { TODAY, fake } from './post/helpers.ts';

const boom = (): never => {
  throw new Error('boom');
};
const rejected = (): Promise<never> => Promise.reject(new Error('late'));

/** Hooks that must all refuse, named for the failure message. */
const REFUSING: readonly (readonly [string, () => unknown])[] = [
  ['sync false', () => false],
  ['undefined', () => undefined],
  ['truthy non-boolean', () => 1],
  ['string', () => 'yes'],
  ['throw', boom],
  ['async true', () => Promise.resolve(true)],
  ['async false', () => Promise.resolve(false)],
  ['rejected promise', rejected],
  [
    'thenable with rejecting then',
    () => ({ then: (_res: unknown, rej: (e: unknown) => void) => rej(new Error('x')) }),
  ],
  ['thenable whose then returns a rejected promise', () => ({ then: () => rejected() })],
  ['thenable whose then throws', () => ({ then: boom })],
  [
    'thenable with a throwing getter',
    () => ({
      get then(): never {
        throw new Error('get');
      },
    }),
  ],
  ['thenable true', () => ({ then: () => undefined })],
];

async function unhandled(run: () => void | Promise<void>): Promise<unknown[]> {
  const seen: unknown[] = [];
  const on = (e: unknown): void => void seen.push(e);
  process.on('unhandledRejection', on);
  try {
    await run();
    await new Promise((r) => setTimeout(r, 25));
  } finally {
    process.off('unhandledRejection', on);
  }
  return seen;
}

describe('allowsOnly / swallowThenable', () => {
  it('only exactly true allows', () => {
    expect(allowsOnly(() => true)).toBe(true);
    for (const [name, hook] of REFUSING) expect(allowsOnly(hook), name).toBe(false);
  });
  it('leaves no unhandled rejection', async () => {
    const seen = await unhandled(() => {
      for (const [, hook] of REFUSING) allowsOnly(hook);
      swallowThenable({ then: () => rejected() });
    });
    expect(seen).toEqual([]);
  });
});

describe('quota', () => {
  let pair: CryptoKeyPair;
  let log: readonly Change[];
  beforeAll(async () => {
    pair = (await generateDeviceKeys()).signing;
    let r: Replica = emptyReplica('x');
    for (const id of ['r1', 'r2', 'r3']) {
      r = (write(r, 'c', id, { t: 'v' }) as { replica: Replica }).replica;
    }
    log = insertSignatures(r, await signOwnChanges('syncdemo', pair.privateKey, r, 'main')).log;
  });
  const keys = (): KeySource => ({ keyFor: async () => pair.publicKey }) as unknown as KeySource;
  const read = (quota: (a: string, n: number, s: Replica) => unknown) =>
    readChanges(emptyReplica('n'), log, {
      appId: 'syncdemo',
      dataSet: 'main',
      keys: keys(),
      ownDevice: 'n',
      quota: quota as never,
    });
  it('true allows, everything else cuts like false, nothing unhandled', async () => {
    expect((await read(() => true)).accepted.length).toBe(3);
    for (const [name, hook] of REFUSING) {
      const seen = await unhandled(async () => {
        const r = await read(hook);
        expect(r.accepted.length, name).toBe(0);
      });
      expect(seen, name).toEqual([]);
    }
  });
});

describe('mayInvite / canVouch', () => {
  it('createInvitation allows only on true', async () => {
    const a = await dev('Admin A');
    const entry: DeviceEntry = { ...a.intro, role: 'admin', removed: false, private: false };
    const make = (voucher: Voucher) =>
      createInvitation({ appId: 'syncdemo', voucher }, entry, 'member', new Uint8Array(16), 1e12);
    expect(make({ canVouch: () => true, mayInvite: () => true }).ok).toBe(true);
    expect(make({ canVouch: () => true }).ok).toBe(true);
    for (const [name, hook] of REFUSING) {
      for (const voucher of [
        { canVouch: () => true, mayInvite: hook },
        { canVouch: hook },
      ] as unknown as Voucher[]) {
        const seen = await unhandled(() => {
          const r = make(voucher);
          expect(r.ok, name).toBe(false);
          expect(!r.ok && r.reason, name).toBe('not-allowed');
        });
        expect(seen, name).toEqual([]);
      }
    }
  });
});

describe('approval hook', () => {
  it('a thenable or throwing answer holds', async () => {
    const a = (write(emptyReplica('a'), 'c', 'r', { t: 'v' }) as { replica: Replica }).replica;
    for (const [name, hook] of REFUSING.filter(([n]) => !n.startsWith('thenable true'))) {
      const seen = await unhandled(() => {
        const r = mergeApproved(emptyReplica('b'), a.log, { hook: hook as never });
        expect(r.replica.log.length, name).toBe(0);
        expect(r.replica.approval?.entries.length ?? 0, name).toBeGreaterThan(0);
      });
      expect(seen, name).toEqual([]);
    }
  });
});

describe('mayAcknowledge', () => {
  it('acknowledges only on true', async () => {
    const e = fake();
    const apply = (hook: (by: string) => unknown) =>
      applyReceipts(
        'syncdemo',
        EMPTY_MAILBOX,
        [{ by: 'o', ids: [e.id] }],
        hook as never,
        TODAY,
      ) as { ok: boolean; mailbox?: { acknowledged?: unknown[] } };
    expect(apply(() => true).mailbox?.acknowledged?.length).toBe(1);
    for (const [name, hook] of REFUSING) {
      const seen = await unhandled(() => {
        expect(apply(hook).mailbox?.acknowledged?.length ?? 0, name).toBe(0);
      });
      expect(seen, name).toEqual([]);
    }
  });
});

describe('isApprover', () => {
  it('only true makes an approver', async () => {
    const mk = (isApprover: (d: string) => unknown): ReviewConfig =>
      ({ isApprover }) as unknown as ReviewConfig;
    const good = mk((d) => d === 'b1');
    const l = (write(emptyReplica('l1'), 'plan', 'x', { f: 1 }) as { replica: Replica }).replica;
    const r = merge(emptyReplica('b1'), missingFor(l, {})).replica;
    const req = reviewRequests(r, good)[0];
    expect(req).toBeDefined();
    expect(approveChange(r, req as never, good).ok).toBe(true);
    for (const [name, hook] of REFUSING) {
      const seen = await unhandled(() => {
        expect(approveChange(r, req as never, mk(hook)).ok, name).toBe(false);
      });
      expect(seen, name).toEqual([]);
    }
  });
});

describe('deviceId predicate of the parser', () => {
  it('only true accepts a device id', async () => {
    const raw = {
      device: 'a',
      seq: 1,
      collection: 'c',
      id: 'r',
      kind: 'set',
      fields: { t: 'v' },
      knew: {},
      origin: {},
    };
    const c = (write(emptyReplica('a'), 'c', 'r', { t: 'v' }) as { replica: Replica }).replica
      .log[0];
    expect(parseChange(c, { deviceId: () => true })).toBeDefined();
    void raw;
    for (const [name, hook] of REFUSING) {
      const seen = await unhandled(() => {
        expect(parseChange(c, { deviceId: hook as never }), name).toBeUndefined();
      });
      expect(seen, name).toEqual([]);
    }
  });
});
