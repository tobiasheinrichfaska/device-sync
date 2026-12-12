// audit 81: a role is sent only together with the device key; a client without a signer refuses it.
import { describe, expect, it } from 'vitest';
import { RelayClient } from '../../src/relay/index.ts';
import { ALPHA, mintProof, serverFor } from './helpers.ts';

describe('audit 81: enrol with a role needs a signer', () => {
  for (const way of ['proof', 'invitation'] as const) {
    it(`${way} with a role and no signer answers bad-argument and sends nothing`, async () => {
      const server = serverFor();
      let calls = 0;
      const client = new RelayClient({
        baseUrl: 'https://relay.test',
        appId: 'alpha',
        origin: ALPHA.origin,
        fetch: (...a: Parameters<typeof server.fetch>) => {
          calls += 1;
          return server.fetch(...a);
        },
        store: { get: () => undefined, set: () => undefined, remove: () => undefined },
        clock: server.now,
      });
      const text =
        way === 'proof' ? await mintProof('alpha', server.now()) : 'e1.alpha.1.dev.0.0.0';
      const how =
        way === 'proof' ? { proof: text, role: 'lb:art' } : { invitation: text, role: 'lb:art' };
      const r = await client.enrol(how);
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.kind).toBe('bad-argument');
      expect(calls).toBe(0);
    });
  }

  it('without a role a client without a signer still enrols', async () => {
    const server = serverFor();
    const client = new RelayClient({
      baseUrl: 'https://relay.test',
      appId: 'alpha',
      origin: ALPHA.origin,
      fetch: server.fetch,
      store: (() => {
        let v: string | undefined;
        return {
          get: () => v,
          set: (s: string) => void (v = s),
          remove: () => void (v = undefined),
        };
      })(),
      clock: server.now,
    });
    expect((await client.enrol({ proof: await mintProof('alpha', server.now()) })).ok).toBe(true);
  });
});
