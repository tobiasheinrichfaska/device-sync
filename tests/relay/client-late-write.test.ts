// A store write that the client gave up on (`timeout`) may still land later. The client does NOT
// compensate (documented in docs/relay-protocol.md): no guarantee after an abandoned write.
import { describe, expect, it } from 'vitest';
import { RelayClient, type CredentialStore } from '../../src/relay/index.ts';
import { ALPHA, BASE, mintProof, serverFor } from './helpers.ts';

const sleepMs = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
const T = 15;

function make(store: CredentialStore, server = serverFor()) {
  const client = new RelayClient({
    baseUrl: BASE,
    appId: ALPHA.app,
    origin: ALPHA.origin,
    fetch: server.fetch,
    store,
    clock: server.now,
    random: () => 0.5,
    sleep: () => Promise.resolve(),
    timeoutMs: T,
    backoffBaseMs: 1,
  });
  return { server, client };
}

describe('late landing of an abandoned store write', () => {
  it('an abandoned set may land after forget(); the client makes no compensating write', async () => {
    let value: string | undefined;
    let slow = true;
    let removes = 0;
    let sets = 0;
    const store: CredentialStore = {
      get: () => value,
      set: (t) => {
        sets += 1;
        return slow
          ? new Promise<void>((r) =>
              setTimeout(() => {
                value = t;
                r();
              }, 100),
            )
          : void (value = t);
      },
      remove: () => {
        removes += 1;
        value = undefined;
      },
    };
    const { server, client } = make(store);
    const e = await client.enrol({ proof: await mintProof('alpha', server.now()) });
    expect(e.ok).toBe(false);
    slow = false;
    expect((await client.forget()).ok).toBe(true);
    expect(value).toBeUndefined();
    await sleepMs(250);
    expect(value).toBeDefined(); // the abandoned write landed late: no guarantee
    expect(removes).toBe(1); // only the forget, no compensation
    expect(sets).toBe(1);
  });

  it('a store that never settles a write does not hang later calls; unsaved credentials still work', async () => {
    let value: string | undefined;
    let first = true;
    const store: CredentialStore = {
      get: () => value,
      set: (t) => {
        if (first) {
          first = false;
          return new Promise<void>(() => undefined);
        }
        value = t;
      },
      remove: () => {
        value = undefined;
      },
    };
    const { server, client } = make(store);
    const e = await client.enrol({ proof: await mintProof('alpha', server.now()) });
    expect(e.ok).toBe(false);
    expect(client.hasUnsavedCredentials()).toBe(true);
    const saved = await client.saveCredentials();
    expect(saved.ok).toBe(true);
    expect(client.hasUnsavedCredentials()).toBe(false);
    expect(value).toBeDefined();
  });
});
