// audit 81: buffers of another realm (vm context, iframe) are accepted like local ones by the sync driver.
import vm from 'node:vm';
import { describe, expect, it } from 'vitest';
import { sealFile } from '../../src/core/index.ts';
import { queueFile, readPacket, takeExchangeFile } from '../../src/sync/index.ts';
import type { SyncRelay } from '../../src/sync/index.ts';
import { APP, freshRandom, note, rounds, step, text, world, type Member } from './helpers.ts';

const foreign = (b: Uint8Array): Uint8Array =>
  vm.runInNewContext('new Uint8Array(a)', { a: Array.from(b) }) as Uint8Array;

const behind = new TextEncoder().encode(
  `{"m":"${APP}-sync:2","r":"0123456789abcdef","s":"main","behind":["d1"]}`,
);

describe('audit 81: foreign-realm buffers (sync)', () => {
  it('the helper really makes a buffer of another realm', () => {
    expect(foreign(behind) instanceof Uint8Array).toBe(false);
  });

  it('readPacket reads a packet of another realm like a local one', () => {
    const local = readPacket(APP, behind);
    expect(local).toMatchObject({ kind: 'behind' });
    expect(readPacket(APP, foreign(behind))).toEqual(local);
  });

  it('takeExchangeFile does not answer bad-input for a file of another realm', async () => {
    const w = await world(['A', 'B']);
    const [a] = w.members as [Member, Member];
    const junk = new TextEncoder().encode('not a file');
    const local = await takeExchangeFile(a.config, {
      file: junk,
      replica: a.replica,
      nowMs: w.now(),
    });
    const other = await takeExchangeFile(a.config, {
      file: foreign(junk),
      replica: a.replica,
      nowMs: w.now(),
    });
    expect(local.ok).toBe(false);
    expect(other).toEqual(local);
    if (!other.ok) expect(other.reason).not.toBe('bad-input');
  });

  it('queueFile takes a file of another realm and keeps a copy', async () => {
    const w = await world(['A', 'B']);
    const [a, b] = w.members as [Member, Member];
    note(a, 'n1', 'x');
    await rounds(w, 3);
    const sealed = await sealFile({
      appId: APP,
      own: { device: a.id, agreement: a.keys.agreement },
      to: { device: b.id, dh: b.intro.dh },
      payload: new TextEncoder().encode('grant'),
      random: freshRandom(3)(12),
    });
    if (!sealed.ok) throw new Error(sealed.reason);
    expect(queueFile(a.config, a.state, b.id, foreign(sealed.file), w.now()).ok).toBe(true);
  });

  it('syncOnce takes relay messages whose content is of another realm', async () => {
    const w = await world(['A', 'B']);
    const [a, b] = w.members as [Member, Member];
    note(a, 'n1', 'hello');
    const wrapped = (inner: SyncRelay): SyncRelay => ({
      deviceId: () => inner.deviceId(),
      drop: (r, o) => inner.drop(r, o),
      collectAll: async (o) => {
        const got = await inner.collectAll(o);
        if (!got.ok) return got;
        return {
          ...got,
          value: {
            ...got.value,
            messages: got.value.messages.map((m) => ({ ...m, content: foreign(m.content) })),
          },
        };
      },
    });
    b.config = { ...b.config, relay: wrapped(b.config.relay) };
    for (let i = 0; i < 6; i += 1) {
      await step(w, a);
      await step(w, b);
      w.advance(1000);
    }
    expect(b.reports.some((r) => r.relay?.kind === 'malformed')).toBe(false);
    expect(text(b, 'n1')).toBeDefined();
  });
});
