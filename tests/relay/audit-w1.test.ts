// Audit findings F1 to F5 of the relay layer: a passing signer or clock fault is not a lost key, shared flights do
// not carry one caller's abort, `poll` ends on abort whatever the handler does, option validation.
import { describe, expect, it } from 'vitest';
import {
  blockAndNote,
  dueBlocks,
  encodeInviteReply,
  noteBlock,
  planDay,
  planFromReports,
  repeatBlocks,
  takeInviteReplies,
} from '../../src/relay/index.ts';
import { mintProof } from './helpers.ts';
import { newSigner, r2Harness } from './helpers-r2.ts';

async function enrolled(over: Record<string, unknown> = {}) {
  const h = await r2Harness(over);
  const r = await h.client.enrol({ proof: await mintProof('alpha', h.server.now()) });
  if (!r.ok) throw new Error('enrol');
  return h;
}

describe('F1: a passing signer or clock fault is signer-failed, never a re-enrolment', () => {
  it('a throwing, rejecting or badly sized signature does not run the hook', async () => {
    for (const mode of ['throw', 'reject', 'short', 'text'] as const) {
      const base = await newSigner();
      let on = false;
      const signer = {
        publicKey: base.signer.publicKey,
        sign: (d: Uint8Array): unknown => {
          if (!on) return base.signer.sign(d);
          if (mode === 'throw') throw new Error('busy');
          if (mode === 'reject') return Promise.reject(new Error('busy'));
          return mode === 'short' ? new Uint8Array(63) : 'x';
        },
      };
      let hooks = 0;
      const h = await enrolled({
        signer,
        maxAttempts: 1,
        reenrol: () => {
          hooks += 1;
          return undefined;
        },
      });
      const before = await h.client.deviceId();
      on = true;
      const r = await h.client.ping();
      expect(r).toMatchObject({ ok: false, kind: 'signer-failed', class: 'retry' });
      expect(hooks).toBe(0);
      on = false;
      expect((await h.client.ping()).ok).toBe(true);
      expect(await h.client.deviceId()).toBe(before);
    }
  });

  it('a clock before second 1 is signer-failed too', async () => {
    let t = 0;
    let hooks = 0;
    const h0 = await r2Harness();
    const h = await enrolled({
      maxAttempts: 1,
      clock: () => t || h0.server.now(),
      reenrol: () => {
        hooks += 1;
        return undefined;
      },
    });
    t = 5;
    expect(await h.client.collect()).toMatchObject({ kind: 'signer-failed', class: 'retry' });
    expect(hooks).toBe(0);
  });

  it('a certificate for another key is still key-missing (reenrol)', async () => {
    const h = await enrolled();
    const other = await newSigner();
    // the stored credentials belong to h.signer; a client with another signer cannot sign for them
    const lost = await r2Harness({ signer: other.signer, store: h.store }, h.server);
    expect(await lost.client.ping()).toMatchObject({ kind: 'key-missing', class: 'reenrol' });
  });
});

describe('F2: a shared flight does not carry the first caller’s abort', () => {
  it('renew: caller A aborting leaves caller B with the real answer', async () => {
    const h = await enrolled({ timeoutMs: 2000 });
    const a = new AbortController();
    const pa = h.client.renew({ signal: a.signal });
    const pb = h.client.renew();
    a.abort();
    expect(await pa).toMatchObject({ ok: false, kind: 'aborted' });
    expect((await pb).ok).toBe(true);
  });

  it('enrol: caller A aborting leaves caller B with the real answer', async () => {
    const h = await r2Harness();
    const a = new AbortController();
    const proof = await mintProof('alpha', h.server.now());
    const pa = h.client.enrol({ proof }, { signal: a.signal });
    const pb = h.client.enrol({ proof });
    a.abort();
    expect(await pa).toMatchObject({ ok: false, kind: 'aborted' });
    expect((await pb).ok).toBe(true);
    expect(await h.client.state()).not.toBe('none');
  });
});

describe('F3: poll ends on abort when onBatch never settles', () => {
  it('returns aborted', async () => {
    const h = await enrolled({ timeoutMs: 5000 });
    const ctl = new AbortController();
    const p = h.client.poll(() => new Promise(() => undefined), { signal: ctl.signal });
    setTimeout(() => ctl.abort(), 50);
    const r = await Promise.race([p, new Promise((res) => setTimeout(() => res('hung'), 2000))]);
    expect(r).toMatchObject({ ok: false, kind: 'aborted' });
  });
});

describe('F4: invite guards its argument', () => {
  it('null, a non-object and a non-string role are bad-argument', async () => {
    const h = await enrolled();
    for (const bad of [null, 'x', 5, { role: 5 }, { role: {} }, { role: null }]) {
      expect(await h.client.invite(bad as never)).toMatchObject({ kind: 'bad-argument' });
    }
  });
});

describe('F5: option validation and never-throw readers', () => {
  it('collectAll bounds are validated like the other numeric options', async () => {
    const h = await enrolled();
    for (const maxCalls of [Number.NaN, 0, -3, 'x' as never, Infinity]) {
      const n = h.calls.length;
      const r = await h.client.collectAll({ maxCalls });
      expect(r.ok).toBe(true);
      expect(h.calls.length - n).toBeGreaterThanOrEqual(1);
      expect(h.calls.length - n).toBeLessThanOrEqual(1_000);
    }
    expect((await h.client.collectAll({ maxMessages: Number.NaN, maxBytes: Number.NaN })).ok).toBe(
      true,
    );
  });

  const f = `geraet-${'a'.repeat(32)}`;
  const msg = (t: string) => ({ from: f, content: encodeInviteReply('alpha', t)!, ageMs: 0 });

  it('takeInviteReplies keeps its memory and takes nothing on a clock that is no number', () => {
    let inbox = takeInviteReplies('alpha', [msg('Ab1')], 1_000_000).inbox;
    expect(inbox.taken).toHaveLength(1);
    for (const now of [Number.NaN, Infinity, 'x' as never]) {
      const r = takeInviteReplies('alpha', [msg('Zz')], now, inbox);
      expect(r.replies).toHaveLength(0);
      expect(r.inbox.taken).toEqual(inbox.taken);
    }
    inbox = takeInviteReplies('alpha', [msg('Ab2')], 1_000_001, inbox).inbox;
    expect(inbox.taken).toHaveLength(2);
  });

  it('takeInviteReplies never throws on a malformed inbox or batch', () => {
    for (const bad of [{}, null, { taken: 5 }, { taken: [null, 3, { from: 1 }] }]) {
      const r = takeInviteReplies('alpha', [msg('Ab1')], 1_000_000, bad as never);
      expect(r.replies).toHaveLength(1);
    }
    expect(takeInviteReplies('alpha', null as never, 1).replies).toEqual([]);
  });

  it('planDay never throws and repeatBlocks refuses a today that is no day', async () => {
    for (const ms of [Number.NaN, Infinity, -1, 1e20]) expect(planDay(ms)).toBe('');
    expect(planDay(0)).toBe('1970-01-01');
    const plan = noteBlock([], { device: f, today: '2026-01-01' });
    const h = await r2Harness();
    for (const today of ['', '+010000-01-01', 5 as never, undefined as never]) {
      const r = await repeatBlocks(h.client, plan, { today });
      expect(r).toEqual({ plan, reported: 0, open: 0 });
    }
    const r = await repeatBlocks(h.client, plan, { today: '2026-01-02', max: -1 });
    expect(r.open).toBeLessThanOrEqual(1);
  });
});

describe('audit: a signer that never works ends in a fatal signer-failed; a bad `today` is refused before sending', () => {
  const broken = async () => {
    const base = await newSigner();
    let fail = false;
    const signer = {
      publicKey: base.signer.publicKey,
      sign: (d: Uint8Array): unknown =>
        fail ? Promise.reject(new Error('lost')) : base.signer.sign(d),
    };
    let hooks = 0;
    const h = await enrolled({
      signer,
      maxAttempts: 1,
      sleep: () => Promise.resolve(),
      reenrol: () => {
        hooks += 1;
        return undefined;
      },
    });
    return { h, hooks: () => hooks, set: (v: boolean) => (fail = v) };
  };

  it('poll ends after 5 signer-failed results in a row with class fatal and never runs the hook', async () => {
    const b = await broken();
    b.set(true);
    const ac = new AbortController();
    const end = await b.h.client.poll(() => undefined, { signal: ac.signal });
    expect(end).toMatchObject({ ok: false, kind: 'signer-failed', class: 'fatal' });
    expect(b.hooks()).toBe(0);
  });

  it('a signer failing once or four times then working never escalates', async () => {
    const b = await broken();
    for (let round = 0; round < 3; round++) {
      b.set(true);
      for (let i = 0; i < 4; i++) {
        expect(await b.h.client.ping()).toMatchObject({ kind: 'signer-failed', class: 'retry' });
      }
      b.set(false);
      expect((await b.h.client.ping()).ok).toBe(true);
    }
  });
});

describe('audit: blockAndNote with a today that is no day', () => {
  it('refuses before anything is sent and keeps the plan', async () => {
    let sent = 0;
    const client = {
      deviceId: () => Promise.resolve('geraet-' + '1'.repeat(32)),
      block: () => {
        sent += 1;
        return Promise.resolve({ ok: true } as never);
      },
    };
    const dev = 'geraet-' + '2'.repeat(32);
    const r = await blockAndNote(client, [], dev, { today: planDay(Number.NaN) });
    expect(sent).toBe(0);
    expect(r.result).toMatchObject({ ok: false, kind: 'bad-argument' });
    expect(r.plan).toEqual([]);
    expect(
      dueBlocks([{ device: dev, since: '2026-01-01', until: '2099-01-01' }], { today: '' }),
    ).toEqual([]);
    expect(planFromReports([], [{ device: dev, since: '2026-01-01' }], '')).toEqual([]);
  });
});

describe('wave 36: signer-failed counts per call; ask is copied and strict', () => {
  it('retried attempts of one call count once: four calls of 3 attempts stay retry, the fifth is fatal', async () => {
    const base = await newSigner();
    let fail = true;
    const signer = {
      publicKey: base.signer.publicKey,
      sign: (d: Uint8Array): unknown =>
        fail ? Promise.reject(new Error('lost')) : base.signer.sign(d),
    };
    const h = await enrolled({ signer, maxAttempts: 3, sleep: () => Promise.resolve() });
    for (let i = 0; i < 4; i++) {
      expect(await h.client.ping()).toMatchObject({ kind: 'signer-failed', class: 'retry' });
    }
    expect(await h.client.ping()).toMatchObject({ kind: 'signer-failed', class: 'fatal' });
    fail = false;
    expect((await h.client.ping()).ok).toBe(true);
    fail = true;
    expect(await h.client.ping()).toMatchObject({ class: 'retry' });
  });

  it('a sparse ask and a hostile ask are bad-argument, never a throw', async () => {
    const h = await enrolled({});
    const sparse = new Array(1) as string[];
    const hostile = [0].map(() => 'x');
    Object.defineProperty(hostile, 0, {
      get() {
        throw new Error('boom');
      },
    });
    const proxied = new Proxy(['geraet-' + '1'.repeat(32)], {
      get() {
        throw new Error('boom');
      },
    });
    for (const ask of [sparse, hostile, proxied, [null as never]]) {
      expect(await h.client.collect({ ask })).toMatchObject({ ok: false, kind: 'bad-argument' });
      expect(await h.client.collectAll({ ask })).toMatchObject({ ok: false, kind: 'bad-argument' });
    }
  });
});
