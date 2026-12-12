// audit 80: buffers of another realm (vm context, iframe) are accepted like local ones by the relay layer.
import vm from 'node:vm';
import { describe, expect, it } from 'vitest';
import { FrameAssembler, RelayClient, readFrame, splitPayload } from '../../src/relay/index.ts';
import { encodeInviteReply, readInviteReply } from '../../src/relay/inviteReply.ts';
import { possessionValue } from '../../src/relay/possession.ts';
import { ALPHA, BASE, mintProof, serverFor } from './helpers.ts';
import { newSigner } from './helpers-r2.ts';

const foreign = (b: Uint8Array): Uint8Array =>
  vm.runInNewContext('new Uint8Array(a)', { a: Array.from(b) }) as Uint8Array;

describe('audit 80: foreign-realm buffers (relay)', () => {
  it('the helper really makes a buffer of another realm', () => {
    expect(foreign(new Uint8Array(2)) instanceof Uint8Array).toBe(false);
  });

  it('splitPayload, readFrame and FrameAssembler.accept give the same result', () => {
    const data = Uint8Array.from({ length: 3000 }, (_, i) => i % 251);
    const local = splitPayload('alpha', data, '0123456789abcdef', { partBytes: 700 });
    const other = splitPayload('alpha', foreign(data), '0123456789abcdef', { partBytes: 700 });
    expect(local.ok).toBe(true);
    expect(other).toEqual(local);
    if (!local.ok) return;
    expect(local.frames.length).toBeGreaterThan(1);
    for (const f of local.frames)
      expect(readFrame('alpha', foreign(f))).toEqual(readFrame('alpha', f));
    const a = new FrameAssembler('alpha');
    let done: unknown;
    for (const f of local.frames) done = a.accept(`geraet-${'ab12'.repeat(8)}`, foreign(f), 1_000);
    expect(done).toMatchObject({ kind: 'complete' });
  });

  it('readInviteReply takes a foreign message', () => {
    const bytes = encodeInviteReply('alpha', 'eyJtIjoieCJ9') as Uint8Array;
    expect(readInviteReply('alpha', foreign(bytes))).toBe('eyJtIjoieCJ9');
  });

  it('possessionValue takes a signature of another realm from the signer', async () => {
    const { signer } = await newSigner();
    const mk = (wrap: (b: Uint8Array) => Uint8Array) =>
      possessionValue({
        signer: {
          publicKey: signer.publicKey,
          sign: (d) => wrap(new Uint8Array(64).fill(d.length % 7)),
        },
        method: 'POST',
        path: '/v1/ping',
        body: '{}',
        certificate: 'x',
        nowMs: 1_700_000_000_999,
      });
    const local = await mk((b) => b);
    expect(local).toBeDefined();
    expect(await mk(foreign)).toBe(local);
  });

  it('RelayClient.drop and ring take foreign content', async () => {
    const server = serverFor();
    const mk = async () => {
      let v: string | undefined;
      const client = new RelayClient({
        baseUrl: BASE,
        appId: ALPHA.app,
        origin: ALPHA.origin,
        fetch: server.fetch,
        store: {
          get: () => v,
          set: (t: string) => void (v = t),
          remove: () => void (v = undefined),
        },
        clock: server.now,
        random: () => 0.5,
        sleep: () => Promise.resolve(),
      });
      const e = await client.enrol({ proof: await mintProof('alpha', server.now()) });
      if (!e.ok) throw new Error('enrol');
      return { client, id: e.value.device };
    };
    const a = await mk();
    const b = await mk();
    const content = new Uint8Array([1, 2, 3]);
    const l = await a.client.drop([{ device: b.id, content }]);
    expect(l.ok).toBe(true);
    const f = await a.client.drop([{ device: b.id, content: foreign(content) }]);
    expect(f.ok).toBe(true);
    const got = await b.client.collect();
    expect(got.ok && got.value.messages.map((m) => Array.from(m.content))).toEqual([
      [1, 2, 3],
      [1, 2, 3],
    ]);
    const request = {
      endpoint: 'https://fcm.googleapis.com/fcm/send/abc:def-123',
      vapid: 'vapid t=a.b.c, k=abc',
      ttl: 60,
      urgency: 'high' as const,
      content,
    };
    const rl = await a.client.ring(request);
    const rf = await a.client.ring({ ...request, content: foreign(content) });
    expect((rl as { kind?: string }).kind).not.toBe('bad-argument');
    expect(rf).toEqual(rl);
  });
});
