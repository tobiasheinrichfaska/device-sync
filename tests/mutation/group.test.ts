// Tests written after hand-rolled mutation testing: each one kills a mutation of the grant and
// rotation-request checks that the existing suite let survive (the check could be deleted and every
// test still passed). The honest case of each crafted payload is checked first, so the refusal is
// about the one claim that is wrong.
import { describe, expect, it } from 'vitest';
import { sealFile } from '../../src/core/index.ts';
import { signText } from '../../src/core/signature.ts';
import {
  acceptGrant,
  issueGrants,
  openRotationRequest,
  rotateGroup,
} from '../../src/group/index.ts';
import { deriveKeyId } from '../../src/group/derive.ts';
import { grantSigText, grantText, requestSigText, requestText } from '../../src/group/wire.ts';
import { APP, fresh, realRandom, seeded, world, type World } from './../group/helpers.ts';
import type { Dev } from '../trust/helpers.ts';

const utf8 = new TextEncoder();
const byUtf8 = (list: string[]): string[] => [...list].sort();

async function forge(w: World, from: Dev, to: Dev, payload: string): Promise<Uint8Array> {
  const sealed = await sealFile({
    appId: APP,
    own: w.own(from),
    to: { device: to.id, dh: to.intro.dh },
    payload: utf8.encode(payload),
    random: realRandom(12),
  });
  if (!sealed.ok) throw new Error(sealed.reason);
  return sealed.file;
}

interface GrantClaims {
  set?: string;
  author?: string;
  audience?: string[];
}

/** A grant properly signed by `issuer` (and sealed by it) with claims the honest code would not make. */
async function craftGrant(w: World, issuer: Dev, to: Dev, claims: GrantClaims = {}) {
  const key = Buffer.alloc(32, 7);
  const set = claims.set ?? 'main';
  const head = {
    set,
    epoch: 1,
    author: claims.author ?? issuer.id,
    from: issuer.id,
    to: to.id,
    kid: await deriveKeyId(APP, set, 1, key),
    audience: claims.audience ?? byUtf8([issuer.id, to.id]),
  };
  const sig = await signText(issuer.keys.signing.privateKey, grantSigText(APP, head));
  return forge(w, issuer, to, grantText(APP, { ...head, key: key.toString('base64url'), sig }));
}

async function accept(w: World, d: Dev, file: Uint8Array) {
  return acceptGrant({
    appId: APP,
    own: w.own(d),
    trust: await w.trustOf(d),
    state: fresh(),
    file,
  });
}

describe('acceptGrant: claims inside a signed grant', () => {
  it('the helper makes an acceptable grant', async () => {
    const w = await world(['A', 'B', 'C']);
    const [a, b] = w.devs as [Dev, Dev, Dev];
    expect((await accept(w, b, await craftGrant(w, a, b))).ok).toBe(true);
  });

  it('refuses a grant whose audience leaves out the receiver or the sender', async () => {
    const w = await world(['A', 'B', 'C']);
    const [a, b, c] = w.devs as [Dev, Dev, Dev];
    const notIn = { ok: false, reason: 'not-in-audience' };
    // audience lacks the receiver B
    expect(
      await accept(w, b, await craftGrant(w, a, b, { audience: byUtf8([a.id, c.id]) })),
    ).toEqual(notIn);
    // audience lacks the sender A (author is C and is listed)
    expect(
      await accept(
        w,
        b,
        await craftGrant(w, a, b, { author: c.id, audience: byUtf8([b.id, c.id]) }),
      ),
    ).toEqual(notIn);
  });

  it('refuses a grant for another data set, although its signature is good', async () => {
    const w = await world(['A', 'B']);
    const [a, b] = w.devs as [Dev, Dev];
    expect(await accept(w, b, await craftGrant(w, a, b, { set: 'other' }))).toEqual({
      ok: false,
      reason: 'wrong-data-set',
    });
  });

  it('refuses a key whose author was removed, though a trusted device hands it on', async () => {
    const w = await world(['A', 'B', 'C']);
    const [a, b, c] = w.devs as [Dev, Dev, Dev];
    const file = await craftGrant(w, a, b, {
      author: c.id,
      audience: byUtf8([a.id, b.id, c.id]),
    });
    expect((await accept(w, b, file)).ok).toBe(true);
    await w.remove(c);
    expect(await accept(w, b, file)).toEqual({ ok: false, reason: 'author-removed' });
  });
});

describe('openRotationRequest: claims inside a signed request', () => {
  async function craftRequest(
    w: World,
    sender: Dev,
    to: Dev,
    over: { from?: string; set?: string },
  ) {
    const head = {
      set: over.set ?? 'main',
      epoch: 0,
      from: over.from ?? sender.id,
      to: to.id,
    };
    const sig = await signText(sender.keys.signing.privateKey, requestSigText(APP, head));
    return forge(w, sender, to, requestText(APP, { ...head, sig }));
  }
  const open = async (w: World, d: Dev, file: Uint8Array) =>
    openRotationRequest({
      appId: APP,
      own: w.own(d),
      trust: await w.trustOf(d),
      state: fresh(),
      file,
    });

  it('the helper makes an acceptable request', async () => {
    const w = await world(['A', 'B', 'C']);
    const [a, b] = w.devs as [Dev, Dev, Dev];
    expect((await open(w, a, await craftRequest(w, b, a, {}))).ok).toBe(true);
  });

  it('refuses a request that names another requester than the sender of the file', async () => {
    const w = await world(['A', 'B', 'C']);
    const [a, b, c] = w.devs as [Dev, Dev, Dev];
    expect(await open(w, a, await craftRequest(w, b, a, { from: c.id }))).toEqual({
      ok: false,
      reason: 'bad-payload',
    });
  });

  it('refuses a request for another data set', async () => {
    const w = await world(['A', 'B']);
    const [a, b] = w.devs as [Dev, Dev];
    expect(await open(w, a, await craftRequest(w, b, a, { set: 'other' }))).toEqual({
      ok: false,
      reason: 'wrong-data-set',
    });
  });
});

describe('a device that is both listed as trusted and as removed gets no key', () => {
  it('rotateGroup leaves it out of the audience and the grants', async () => {
    const w = await world(['A', 'B', 'C']);
    const [a, b, c] = w.devs as [Dev, Dev, Dev];
    const trust = await w.trustOf(a);
    expect(trust.trusted.some((d) => d.device === c.id)).toBe(true);
    const r = await rotateGroup({
      appId: APP,
      own: w.own(a),
      trust: { ...trust, removed: [c.id] },
      state: fresh(),
      random: seeded(5),
    });
    if (!r.ok) throw new Error(r.reason);
    expect(r.grants.map((g) => g.to)).toEqual([b.id]);
    expect(r.state.keys[0]?.audience).toEqual(byUtf8([a.id, b.id]));
  });

  it('issueGrants refuses to hand a key to it', async () => {
    const w = await world(['A', 'B', 'C']);
    const [a, , c] = w.devs as [Dev, Dev, Dev];
    const trust = await w.trustOf(a);
    const r = await rotateGroup({
      appId: APP,
      own: w.own(a),
      trust,
      state: fresh(),
      random: seeded(6),
    });
    if (!r.ok) throw new Error(r.reason);
    const out = await issueGrants({
      appId: APP,
      own: w.own(a),
      trust: { ...trust, removed: [c.id] },
      state: r.state,
      to: [c.id],
      which: 'current',
      random: seeded(7),
    });
    expect(out).toEqual({ ok: false, reason: 'bad-recipient' });
  });
});
