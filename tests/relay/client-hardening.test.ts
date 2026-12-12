// The relay client under concurrency and hostile transports: one re-enrolment for calls that fail
// together, no credentials back after `forget()`, a time limit that does not rely on the fetch
// listening to its signal, the JSON content type, and credentials the store would not take.
import { describe, expect, it } from 'vitest';
import {
  RelayClient,
  type CredentialStore,
  type FetchLike,
  type RelayFailure,
  type RelayResult,
} from '../../src/relay/index.ts';
import { ALPHA, BASE, mintProof, serverFor } from './helpers.ts';

const DAY_MS = 86_400_000;
const JSON_TYPE = { 'content-type': 'application/json; charset=utf-8' };

const fail = (r: RelayResult<unknown>): RelayFailure => {
  expect(r.ok).toBe(false);
  return r as RelayFailure;
};

function newClient(
  server: ReturnType<typeof serverFor>,
  store: CredentialStore,
  fetchFn: FetchLike,
  over: Partial<ConstructorParameters<typeof RelayClient>[0]> = {},
): RelayClient {
  return new RelayClient({
    baseUrl: BASE,
    appId: ALPHA.app,
    origin: ALPHA.origin,
    fetch: fetchFn,
    store,
    clock: server.now,
    random: () => 0.5,
    sleep: () => Promise.resolve(),
    ...over,
  });
}

function plainStore(): CredentialStore & { value: string | undefined } {
  const s = {
    value: undefined as string | undefined,
    get: () => s.value,
    set: (t: string) => {
      s.value = t;
    },
    remove: () => {
      s.value = undefined;
    },
  };
  return s;
}

describe('one re-enrolment for calls that fail together', () => {
  it('a second call whose refusal arrives after the re-enrolment does not enrol again', async () => {
    const server = serverFor();
    const store = plainStore();
    let hookCalls = 0;
    let release: () => void = () => undefined;
    const gate = new Promise<void>((ok) => {
      release = ok;
    });
    let staleSeen = 0;
    const fetchFn: FetchLike = async (url, init) => {
      const r = await server.fetch(url, init);
      const expired = r.status === 401 && url.endsWith('/v1/ping');
      if (expired) {
        staleSeen += 1;
        // The second refusal is held back until the first call has re-enrolled and stored.
        if (staleSeen === 2) await gate;
      }
      return r;
    };
    const client = newClient(server, store, fetchFn, {
      reenrol: async () => {
        hookCalls += 1;
        return { proof: await mintProof('alpha', server.now()) };
      },
    });
    expect((await client.enrol({ proof: await mintProof('alpha', server.now()) })).ok).toBe(true);
    const first = await client.deviceId();
    server.control.advanceTime(91 * DAY_MS);
    const a = client.ping();
    const b = client.ping();
    const ra = await a;
    expect(ra.ok).toBe(true);
    release();
    const rb = await b;
    expect(rb.ok).toBe(true);
    expect(hookCalls).toBe(1);
    // One device id change, not two.
    const second = await client.deviceId();
    expect(second).not.toBe(first);
  });

  it('calls that fail together while the re-enrolment runs share it', async () => {
    const server = serverFor();
    const store = plainStore();
    let hookCalls = 0;
    const client = newClient(server, store, server.fetch, {
      reenrol: async () => {
        hookCalls += 1;
        return { proof: await mintProof('alpha', server.now()) };
      },
    });
    await client.enrol({ proof: await mintProof('alpha', server.now()) });
    server.control.advanceTime(91 * DAY_MS);
    const all = await Promise.all([client.ping(), client.ping(), client.ping(), client.ping()]);
    expect(all.every((r) => r.ok)).toBe(true);
    expect(hookCalls).toBe(1);
  });
});

describe('nothing comes back after forget()', () => {
  it('a renewal whose store read was slow and old does not write the credentials back', async () => {
    const server = serverFor();
    let text: string | undefined;
    let slow = false;
    let release: (() => void) | undefined;
    const store: CredentialStore = {
      get: () => {
        if (!slow) return text;
        slow = false;
        const snapshot = text;
        return new Promise<string | undefined>((ok) => {
          release = () => ok(snapshot);
        });
      },
      set: (t: string) => {
        text = t;
      },
      remove: () => {
        text = undefined;
      },
    };
    const fetchFn: FetchLike = async (url, init) => {
      const r = await server.fetch(url, init);
      // The next read of the store (the check before the renewed access is written) is a slow one.
      if (url.endsWith('/v1/erneuern')) slow = true;
      return r;
    };
    const client = newClient(server, store, fetchFn);
    expect((await client.enrol({ proof: await mintProof('alpha', server.now()) })).ok).toBe(true);
    const renewal = client.renew();
    for (let i = 0; i < 200 && release === undefined; i += 1)
      await new Promise((r) => setTimeout(r, 1));
    expect(release).toBeDefined();
    expect((await client.forget()).ok).toBe(true);
    expect(text).toBeUndefined();
    release?.();
    const r = fail(await renewal);
    expect(r.kind).toBe('superseded');
    expect(text).toBeUndefined();
    expect(await client.state()).toBe('none');
  });

  it('an enrolment that was on its way when the person forgot is not stored', async () => {
    const server = serverFor();
    const store = plainStore();
    let release: () => void = () => undefined;
    const gate = new Promise<void>((ok) => {
      release = ok;
    });
    const fetchFn: FetchLike = async (url, init) => {
      const r = await server.fetch(url, init);
      if (url.endsWith('/v1/einschreiben')) await gate;
      return r;
    };
    const client = newClient(server, store, fetchFn);
    const enrolment = client.enrol({ proof: await mintProof('alpha', server.now()) });
    await new Promise((r) => setTimeout(r, 5));
    await client.forget();
    release();
    expect(fail(await enrolment).kind).toBe('superseded');
    expect(store.value).toBeUndefined();
    expect(client.hasUnsavedCredentials()).toBe(false);
  });

  it('a store write that fails after forget() is superseded and keeps nothing in memory', async () => {
    const server = serverFor();
    let rejectSet: (e: Error) => void = () => undefined;
    let setStarted = false;
    let text: string | undefined;
    const store: CredentialStore = {
      get: () => text,
      set: () => {
        setStarted = true;
        return new Promise<void>((_ok, no) => {
          rejectSet = no;
        });
      },
      remove: () => {
        text = undefined;
      },
    };
    const client = newClient(server, store, server.fetch);
    const enrolment = client.enrol({ proof: await mintProof('alpha', server.now()) });
    for (let i = 0; i < 200 && !setStarted; i += 1) await new Promise((r) => setTimeout(r, 1));
    expect(setStarted).toBe(true);
    const forgetting = client.forget();
    rejectSet(new Error('quota'));
    await forgetting;
    expect(fail(await enrolment).kind).toBe('superseded');
    expect(client.hasUnsavedCredentials()).toBe(false);
    expect(await client.state()).toBe('none');
  });
});

describe('the time limit does not depend on the fetch listening to its signal', () => {
  it('a fetch that never answers and ignores the signal ends as a timeout', async () => {
    const server = serverFor();
    const client = newClient(server, plainStore(), () => new Promise<Response>(() => undefined), {
      timeoutMs: 30,
      maxAttempts: 2,
    });
    const t0 = Date.now();
    const r = fail(await client.health());
    expect(r.kind).toBe('timeout');
    expect(r.attempts).toBe(2);
    expect(Date.now() - t0).toBeLessThan(2000);
  });

  it('a body that never ends and ignores the signal ends as a timeout', async () => {
    const server = serverFor();
    const hanging = (): Response =>
      new Response(new ReadableStream({ pull: () => new Promise(() => undefined) }), {
        status: 200,
        headers: JSON_TYPE,
      });
    const client = newClient(server, plainStore(), () => Promise.resolve(hanging()), {
      timeoutMs: 30,
      maxAttempts: 1,
    });
    expect(fail(await client.health()).kind).toBe('timeout');
  });

  it('a late answer is thrown away: nothing is stored or noted after the timeout', async () => {
    const server = serverFor();
    const store = plainStore();
    const first = newClient(server, store, server.fetch);
    await first.enrol({ proof: await mintProof('alpha', server.now()) });
    const kept = store.value;
    let late: (() => void) | undefined;
    const fetchFn: FetchLike = async (url, init) => {
      const r = await server.fetch(url, init);
      await new Promise<void>((ok) => {
        late = ok;
      });
      return r;
    };
    const client = newClient(server, store, fetchFn, { timeoutMs: 30, maxAttempts: 1 });
    expect(fail(await client.renew()).kind).toBe('timeout');
    late?.();
    await new Promise((r) => setTimeout(r, 10));
    expect(store.value).toBe(kept);
  });

  it('the caller aborting ends the call although the fetch does not listen', async () => {
    const server = serverFor();
    const client = newClient(server, plainStore(), () => new Promise<Response>(() => undefined), {
      timeoutMs: 60_000,
    });
    const abort = new AbortController();
    const p = client.health({ signal: abort.signal });
    setTimeout(() => abort.abort(), 10);
    expect(fail(await p).kind).toBe('aborted');
  });
});

describe('the answers are JSON', () => {
  const run = async (make: () => Response, call: 'health' | 'ping' = 'health') => {
    const server = serverFor();
    const store = plainStore();
    if (call === 'ping') {
      const e = newClient(server, store, server.fetch);
      await e.enrol({ proof: await mintProof('alpha', server.now()) });
    }
    const client = newClient(server, store, () => Promise.resolve(make()), {
      maxAttempts: 1,
    });
    return fail(await (call === 'health' ? client.health() : client.ping()));
  };
  const ok = '{"ok":true,"stand":"x"}';

  it('a success body of another content type is malformed, whatever it says', async () => {
    expect((await run(() => new Response(ok, { status: 200 }))).kind).toBe('malformed');
    expect(
      (await run(() => new Response(ok, { status: 200, headers: { 'content-type': 'text/html' } })))
        .kind,
    ).toBe('malformed');
    expect(
      (
        await run(
          () => new Response(ok, { status: 200, headers: { 'content-type': 'application/jsonp' } }),
        )
      ).kind,
    ).toBe('malformed');
  });

  it('the protocol content type, in any case and with parameters, is taken', async () => {
    const server = serverFor();
    for (const type of [
      'application/json; charset=utf-8',
      'Application/JSON',
      'application/json ; charset=UTF-8',
    ]) {
      const client = newClient(server, plainStore(), () =>
        Promise.resolve(new Response(ok, { status: 200, headers: { 'content-type': type } })),
      );
      const r = await client.health();
      expect(r.ok, type).toBe(true);
    }
  });

  it('an error body of another content type is not read as a protocol refusal', async () => {
    const body = JSON.stringify({ fehler: 'x', art: 'gesperrt' });
    // A gateway page that happens to hold a protocol-looking text is a gateway page.
    const r = await run(
      () => new Response(body, { status: 403, headers: { 'content-type': 'text/plain' } }),
      'ping',
    );
    expect(r.kind).toBe('malformed');
    expect(r.token).toBeNull();
    const busy = await run(
      () => new Response(body, { status: 503, headers: { 'content-type': 'text/html' } }),
      'ping',
    );
    expect(busy.kind).toBe('unavailable');
  });
});

describe('credentials the store would not take', () => {
  function flaky() {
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
    return { s, store };
  }

  it('forget() drops them', async () => {
    const server = serverFor();
    const { s, store } = flaky();
    s.writable = false;
    const client = newClient(server, store, server.fetch);
    expect(fail(await client.enrol({ proof: await mintProof('alpha', server.now()) })).kind).toBe(
      'store-failed',
    );
    expect(client.hasUnsavedCredentials()).toBe(true);
    await client.forget();
    expect(client.hasUnsavedCredentials()).toBe(false);
    expect(await client.state()).toBe('none');
  });

  it('a renewal of credentials that are only in memory keeps the new ones in memory until they can be stored', async () => {
    const server = serverFor();
    const { s, store } = flaky();
    s.writable = false;
    const client = newClient(server, store, server.fetch);
    await client.enrol({ proof: await mintProof('alpha', server.now()) });
    const before = await client.deviceId();
    const r = fail(await client.renew());
    expect(r.kind).toBe('storage');
    expect(client.hasUnsavedCredentials()).toBe(true);
    s.writable = true;
    expect((await client.saveCredentials()).ok).toBe(true);
    expect(s.text).toBeDefined();
    expect(await client.deviceId()).toBe(before);
  });

  it('saving never overwrites what another tab stored meanwhile', async () => {
    const server = serverFor();
    const { s, store } = flaky();
    s.writable = false;
    const client = newClient(server, store, server.fetch);
    await client.enrol({ proof: await mintProof('alpha', server.now()) });
    const otherStore = plainStore();
    const other = newClient(server, otherStore, server.fetch);
    await other.enrol({ proof: await mintProof('alpha', server.now()) });
    s.text = otherStore.value;
    s.writable = true;
    expect(fail(await client.saveCredentials()).kind).toBe('superseded');
    expect(s.text).toBe(otherStore.value);
    expect(client.hasUnsavedCredentials()).toBe(false);
  });

  it('a device that is blocked and only in memory gets the blocked mark', async () => {
    const server = serverFor();
    const { s, store } = flaky();
    s.writable = false;
    const told: string[] = [];
    let block = false;
    const fetchFn: FetchLike = (url, init) =>
      block && url.endsWith('/v1/ping')
        ? Promise.resolve(
            new Response(JSON.stringify({ fehler: 'blocked', art: 'gesperrt' }), {
              status: 403,
              headers: { ...JSON_TYPE, 'access-control-allow-origin': ALPHA.origin },
            }),
          )
        : server.fetch(url, init);
    const client = newClient(server, store, fetchFn, {
      onBlocked: (info) => {
        told.push(info.device);
      },
    });
    await client.enrol({ proof: await mintProof('alpha', server.now()) });
    const id = (await client.deviceId()) as string;
    s.writable = true;
    block = true;
    expect(fail(await client.ping()).kind).toBe('device-blocked');
    expect(told).toEqual([id]);
    expect(s.text).toBeDefined();
    expect(client.hasUnsavedCredentials()).toBe(false);
    expect(await client.state()).toBe('blocked');
  });
});
