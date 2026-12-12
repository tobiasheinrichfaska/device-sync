// Re-enrolment over expired credentials that the store would not replace, and a shared re-enrolment
// that no single caller's abort may cancel.
import { describe, expect, it } from 'vitest';
import {
  RelayClient,
  type CredentialStore,
  type RelayFailure,
  type RelayResult,
} from '../../src/relay/index.ts';
import { ALPHA, BASE, mintProof, serverFor } from './helpers.ts';

const DAY_MS = 86_400_000;

const fail = (r: RelayResult<unknown>): RelayFailure => {
  expect(r.ok).toBe(false);
  return r as RelayFailure;
};

function setup(reenrol: () => Promise<{ proof: string }>) {
  const server = serverFor();
  const s = { text: undefined as string | undefined, writable: true };
  const store: CredentialStore = {
    get: () => s.text,
    set: (t: string) => {
      if (!s.writable) throw new Error('quota');
      s.text = t;
    },
    remove: () => {
      s.text = undefined;
    },
  };
  const client = new RelayClient({
    baseUrl: BASE,
    appId: ALPHA.app,
    origin: ALPHA.origin,
    fetch: server.fetch,
    store,
    clock: server.now,
    random: () => 0.5,
    sleep: () => Promise.resolve(),
    reenrol,
  });
  return { server, s, client };
}

describe('re-enrolment over expired stored credentials that cannot be replaced', () => {
  it('uses the new credentials from memory, enrols once, and saves them over the stale ones', async () => {
    let hooks = 0;
    let serverRef: ReturnType<typeof serverFor> | undefined;
    const h = setup(async () => {
      hooks += 1;
      return { proof: await mintProof('alpha', serverRef!.now()) };
    });
    serverRef = h.server;
    expect((await h.client.enrol({ proof: await mintProof('alpha', h.server.now()) })).ok).toBe(
      true,
    );
    const oldText = h.s.text;
    const oldDevice = await h.client.deviceId();
    h.server.control.advanceTime(91 * DAY_MS);
    h.s.writable = false;
    expect((await h.client.ping()).ok).toBe(true);
    expect(hooks).toBe(1);
    expect(h.client.hasUnsavedCredentials()).toBe(true);
    expect(await h.client.deviceId()).not.toBe(oldDevice);
    expect(await h.client.state()).toBe('ready');
    // No second proof is burned while the unsaved credentials are good.
    expect((await h.client.ping()).ok).toBe(true);
    expect(hooks).toBe(1);
    expect(h.s.text).toBe(oldText);
    h.s.writable = true;
    expect((await h.client.saveCredentials()).ok).toBe(true);
    expect(h.client.hasUnsavedCredentials()).toBe(false);
    expect(h.s.text).not.toBe(oldText);
    expect((await h.client.ping()).ok).toBe(true);
    expect(hooks).toBe(1);
  });

  it('credentials another tab stored meanwhile are still not overwritten', async () => {
    let serverRef: ReturnType<typeof serverFor> | undefined;
    const h = setup(async () => ({ proof: await mintProof('alpha', serverRef!.now()) }));
    serverRef = h.server;
    await h.client.enrol({ proof: await mintProof('alpha', h.server.now()) });
    h.server.control.advanceTime(91 * DAY_MS);
    h.s.writable = false;
    expect((await h.client.ping()).ok).toBe(true);
    const otherText = (() => {
      const t = { v: undefined as string | undefined };
      const other = new RelayClient({
        baseUrl: BASE,
        appId: ALPHA.app,
        origin: ALPHA.origin,
        fetch: h.server.fetch,
        store: { get: () => t.v, set: (x: string) => void (t.v = x), remove: () => void 0 },
        clock: h.server.now,
      });
      return { t, other };
    })();
    await otherText.other.enrol({ proof: await mintProof('alpha', h.server.now()) });
    h.s.text = otherText.t.v;
    h.s.writable = true;
    expect(fail(await h.client.saveCredentials()).kind).toBe('superseded');
    expect(h.s.text).toBe(otherText.t.v);
  });
});

describe('the shared re-enrolment is not bound to one caller', () => {
  it('a caller that aborts gets `aborted`, the other still gets its answer, one proof is used', async () => {
    let hooks = 0;
    let release: () => void = () => undefined;
    const gate = new Promise<void>((ok) => {
      release = ok;
    });
    let entered: () => void = () => undefined;
    const inHook = new Promise<void>((ok) => {
      entered = ok;
    });
    let serverRef: ReturnType<typeof serverFor> | undefined;
    const h = setup(async () => {
      hooks += 1;
      entered();
      await gate;
      return { proof: await mintProof('alpha', serverRef!.now()) };
    });
    serverRef = h.server;
    await h.client.enrol({ proof: await mintProof('alpha', h.server.now()) });
    h.server.control.advanceTime(91 * DAY_MS);
    const ac = new AbortController();
    const a = h.client.ping({ signal: ac.signal });
    const b = h.client.ping();
    await inHook;
    ac.abort();
    release();
    expect(fail(await a).kind).toBe('aborted');
    expect((await b).ok).toBe(true);
    expect(hooks).toBe(1);
    expect(await h.client.state()).toBe('ready');
  });
});
