// An invalid app id or data set is a code (drivers) or `false` (predicates), never a throw; writers
// still throw on an invalid app id (a programming error).
import { describe, expect, it } from 'vitest';
import {
  checkMeetingCode,
  looksLikeRemovalNotice,
  writeRemovalNotice,
} from '../../src/trust/index.ts';
import {
  looksLikePacket,
  makeExchangeFile,
  syncOnce,
  takeExchangeFile,
  writePostPacket,
} from '../../src/sync/index.ts';
import { openChannel } from '../../src/channel/index.ts';
import { emptyReplica } from '../../src/log/index.ts';
import { world, TRUST } from './helpers.ts';

const BAD = ['', 'BAD APP', 'a', 'x'.repeat(40)];

describe('invalid app ids and data sets', () => {
  it('predicates answer false, writers still throw', () => {
    for (const id of BAD) {
      expect(looksLikePacket(id, new Uint8Array(200))).toBe(false);
      expect(looksLikeRemovalNotice(id, new Uint8Array(200))).toBe(false);
      expect(() => writePostPacket(id, '0123456789abcdef', 'x')).toThrow();
      expect(() => writeRemovalNotice(id, [])).toThrow();
    }
  });

  it('drivers answer bad-input and leave the state alone', async () => {
    const w = await world(['A', 'B']);
    const [a, b] = w.members as [(typeof w.members)[0], (typeof w.members)[0]];
    const trusts = [
      ...BAD.map((appId) => ({ ...TRUST, appId })),
      { ...TRUST, dataSet: '' },
      { ...TRUST, dataSet: 'bad set' },
    ];
    for (const trust of trusts) {
      const cfg = { ...a.config, trust };
      const before = JSON.stringify(a.state);
      const r = await syncOnce(cfg, a.state, a.replica, w.now());
      expect(r).toEqual({ ok: false, reason: 'bad-input' });
      expect(JSON.stringify(a.state)).toBe(before);
      expect(a.state.busy).toBeFalsy();
      const made = await makeExchangeFile(
        { ...cfg, post: {} },
        { to: b.id, replica: a.replica, nowMs: w.now() },
      );
      expect(made).toMatchObject({ ok: false, reason: 'bad-input' });
      const took = await takeExchangeFile(
        { ...cfg, post: {} },
        { file: new Uint8Array(10), replica: a.replica, nowMs: w.now() },
      );
      expect(took).toMatchObject({ ok: false, reason: 'bad-input' });
    }
  });

  it('openChannel takes nothing for an invalid app id and never throws', async () => {
    const w = await world(['A']);
    const a = w.members[0]!;
    for (const appId of BAD) {
      const r = await openChannel({
        appId,
        own: { device: a.id, agreements: [a.keys.agreement] },
        envelopes: ['x', 'y'],
        authorKey: () => undefined,
        keys: { keyFor: () => undefined } as never,
        mayWrite: () => true,
      });
      expect(r).toMatchObject({ taken: [], rejected: [], waiting: [], skipped: 2, applied: 0 });
    }
    void emptyReplica;
  });

  it('checkMeetingCode answers changed for an invalid app id', async () => {
    const w = await world(['A']);
    const a = w.members[0]!;
    const code = {
      introduction: a.intro,
      role: 'admin',
      time: 1000,
      proof: 'x',
    } as never;
    for (const appId of BAD) {
      expect(await checkMeetingCode({ ...TRUST, appId } as never, code, 1000)).toEqual({
        ok: false,
        reason: 'changed',
      });
    }
  });
});
