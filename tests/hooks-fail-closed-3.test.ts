// `special`, `KeySource.keyFor` and the `openChannel` hooks fail closed: only the exact answers mean
// something, a throw or a bad answer refuses (or means "no key"), and nothing rejects `readChanges` /
// `openChannel` or leaves an unhandled rejection.
import { describe, expect, it } from 'vitest';
import {
  generateDeviceKeys,
  generateExportableDeviceKeys,
  publicKeys,
  type Envelope,
} from '../src/core/index.ts';
import { channelKeys, openChannel, sealChannel } from '../src/channel/index.ts';
import {
  emptyReplica,
  insertSignatures,
  merge,
  readChanges,
  signOwnChanges,
  write,
  type KeySource,
  type Replica,
} from '../src/log/index.ts';
import { addDevice, computeTrust, newDeviceId } from '../src/trust/index.ts';
import { APP, TRUST, world, type Member } from './sync/helpers.ts';
import { REFUSING, boom, rejected, unhandled } from './hook-matrix.ts';

const BAD_SPECIAL: readonly (readonly [string, () => unknown])[] = [
  ...REFUSING,
  ['true', () => true],
  ['one', () => 1],
  ['object', () => ({})],
  ['wrong case', () => 'Checked'],
];

describe('JudgeOptions.special', () => {
  const unsigned = (): Replica => {
    let r = emptyReplica('x');
    for (const id of ['r1', 'r2'])
      r = (write(r, 'c', id, { t: 'v' }) as { replica: Replica }).replica;
    return r;
  };
  const keys: KeySource = { keyFor: async () => undefined };
  const read = (special: unknown) =>
    readChanges(emptyReplica('n'), unsigned().log, {
      appId: 'syncdemo',
      dataSet: 'main',
      keys,
      ownDevice: 'n',
      special: special as never,
    });

  it("'checked' accepts unsigned changes, 'false' refuses, 'pending' waits", async () => {
    expect((await read(() => 'checked')).accepted.length).toBe(2);
    expect((await read(() => 'false')).accepted.length).toBe(0);
    expect((await read(() => 'pending')).pending.length).toBe(2);
  });
  it('any other answer refuses and nothing is unhandled', async () => {
    for (const [name, hook] of BAD_SPECIAL) {
      const seen = await unhandled(async () => {
        const out = await read(hook);
        expect(out.accepted.length, name).toBe(0);
        expect(out.pending.length, name).toBe(0);
      });
      expect(seen, name).toEqual([]);
    }
  });
  it('a refusal by a bad answer is not-allowed, the same as false', async () => {
    const out = await read(() => Promise.resolve('checked'));
    expect(out.rejections[0]?.reason).toBe('not-allowed');
  });
});

describe('KeySource.keyFor', () => {
  it('a throw or a rejection means no key: the author stays unknown, readChanges does not reject', async () => {
    const r = unsigned2();
    const pair = (await generateDeviceKeys()).signing;
    const log = insertSignatures(
      r,
      await signOwnChanges('syncdemo', pair.privateKey, r, 'main'),
    ).log;
    for (const keyFor of [boom, rejected, () => Promise.reject(new Error('x'))]) {
      for (const special of [undefined, () => undefined]) {
        const seen = await unhandled(async () => {
          const out = await readChanges(emptyReplica('n'), log, {
            appId: 'syncdemo',
            dataSet: 'main',
            keys: { keyFor } as unknown as KeySource,
            ownDevice: 'n',
            ...(special ? { special } : {}),
          });
          expect(out.accepted.length).toBe(0);
          expect(out.pending.length).toBe(log.length);
        });
        expect(seen).toEqual([]);
      }
    }
  });
});

function unsigned2(): Replica {
  let r = emptyReplica('x');
  for (const id of ['r1', 'r2'])
    r = (write(r, 'c', id, { t: 'v' }) as { replica: Replica }).replica;
  return r;
}

const CH = 'times:c';
const rand = (n: number): Uint8Array => crypto.getRandomValues(new Uint8Array(n));

describe('openChannel hooks', () => {
  async function setup() {
    const w = await world(['A', 'B', 'C']);
    const [a, , c] = w.members as [Member, Member, Member];
    const keys = await generateExportableDeviceKeys();
    const id = newDeviceId(rand(16));
    const pub = await publicKeys(keys);
    const added = addDevice(a.replica, TRUST, { device: id, name: 'Arch', ...pub }, 'member', {
      time: 1,
    });
    if (!added.ok) throw new Error(added.reason);
    a.replica = insertSignatures(
      added.replica,
      await signOwnChanges(APP, a.keys.signing.privateKey, added.replica, TRUST.dataSet),
    );
    c.replica = merge(c.replica, a.replica.log).replica;
    const direct = typeof c.config.direct === 'function' ? c.config.direct() : c.config.direct;
    const trust = await computeTrust(c.replica, direct, TRUST);
    const ck = channelKeys(trust, { device: c.id, publicKey: c.keys.signing.publicKey });
    let r = emptyReplica(id);
    r = (write(r, 'times', 'r1', { text: 'x' }, { time: 1 }) as { replica: Replica }).replica;
    const sealed = await sealChannel({
      appId: APP,
      author: { device: id, signing: keys.signing.privateKey },
      channel: CH,
      replica: r,
      readers: [c.intro.dh],
      day: '2027-01-15',
      random: rand,
    });
    if (!sealed.ok) throw new Error(sealed.reason);
    const open = (extra: Record<string, unknown>) =>
      openChannel({
        appId: APP,
        own: { device: c.id, agreements: [c.keys.agreement] },
        envelopes: sealed.envelopes as readonly Envelope[],
        authorKey: ck.authorKey,
        keys: ck.keys,
        mayWrite: (device: string, channel: string) => device === id && channel === CH,
        ...extra,
      });
    return { open, ck };
  }

  it('a plain run takes the envelope', async () => {
    const s = await setup();
    expect((await s.open({})).taken.length).toBe(1);
  });
  it('a bad or throwing judge hook never rejects openChannel and takes nothing (fail closed)', async () => {
    const s = await setup();
    for (const [name, hook] of BAD_SPECIAL) {
      if (name === 'object') continue; // a plain object: no extra hooks
      const seen = await unhandled(async () => {
        const out = await s.open({ judge: hook });
        expect(out.taken, name).toEqual([]);
        expect(out.rejected, name).toEqual([]);
        expect(
          out.waiting.map((w) => w.code),
          name,
        ).toEqual(['judge-failed']);
      });
      expect(seen, name).toEqual([]);
    }
  });
  it('a judge result whose special answers badly refuses the change', async () => {
    const s = await setup();
    for (const [name, hook] of BAD_SPECIAL) {
      if (name === 'undefined') continue; // undefined means: judge as usual
      const seen = await unhandled(async () => {
        const out = await s.open({ judge: () => ({ special: hook }) });
        expect(out.taken.length, name).toBe(0);
      });
      expect(seen, name).toEqual([]);
    }
  });
  it('a throwing or rejecting `already.has` means "not taken before"', async () => {
    const s = await setup();
    for (const has of [boom, rejected, () => 1]) {
      const seen = await unhandled(async () => {
        const out = await s.open({ already: { has } });
        expect(out.taken.length).toBe(1);
      });
      expect(seen).toEqual([]);
    }
  });
  it('a throwing or rejecting keyFor leaves the envelope waiting, not thrown', async () => {
    const s = await setup();
    for (const keyFor of [boom, rejected]) {
      const seen = await unhandled(async () => {
        const out = await s.open({ keys: { keyFor } });
        expect(out.taken.length).toBe(0);
        expect(out.waiting.length + out.rejected.length).toBe(1);
      });
      expect(seen).toEqual([]);
    }
  });
});
