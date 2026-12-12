import { describe, expect, it } from 'vitest';
import { emptyReplica, merge, missingFor, write } from '../../src/log/index.ts';
import {
  parseInvitation,
  parseIntroduction,
  parseKnownList,
  parseMeetingCode,
  parseOpenInvitation,
  parseReply,
  readRemovalNotice,
  resolveValidators,
} from '../../src/trust/index.ts';

const o = { appId: 'syncdemo' };
const valid = resolveValidators(undefined);

const boom = () => {
  throw new Error('hostile');
};
const throwingProxy = new Proxy({}, { getPrototypeOf: boom, ownKeys: boom, get: boom, has: boom });
const throwingGetter = {
  get device() {
    return boom();
  },
  get name() {
    return boom();
  },
  get role() {
    return boom();
  },
};
const cyclic: Record<string, unknown> = {};
cyclic.self = cyclic;
const revoked = (() => {
  const r = Proxy.revocable({}, {});
  r.revoke();
  return r.proxy;
})();
const revokedArray = (() => {
  const r = Proxy.revocable([], {});
  r.revoke();
  return r.proxy;
})();
const hostile: unknown[] = [
  throwingProxy,
  throwingGetter,
  cyclic,
  revoked,
  revokedArray,
  [throwingProxy, throwingGetter, cyclic],
  new Proxy([], { get: boom }),
  Object.create(null, { device: { get: boom, enumerable: true } }),
];

describe('trust readers never throw on hostile in-process input', () => {
  for (const [i, h] of hostile.entries()) {
    it(`case ${i}`, () => {
      expect(parseIntroduction(h, valid)).toBeUndefined();
      expect(parseKnownList(h)).toEqual([]);
      expect(parseOpenInvitation(o, h, 0)).toBeUndefined();
      expect(parseInvitation(o, h as string)).toBeUndefined();
      expect(parseReply(o, h as string)).toBeUndefined();
      expect(parseMeetingCode(o, h as Uint8Array)).toBeUndefined();
      expect(readRemovalNotice('syncdemo', h)).toBeUndefined();
      expect(readRemovalNotice(h as string, new Uint8Array(3), h as object)).toBeUndefined();
      expect(parseOpenInvitation(h as typeof o, {}, 0)).toBeUndefined();
    });
  }

  it('one hostile entry in a known list is dropped alone', () => {
    expect(parseKnownList([throwingProxy, throwingGetter, null])).toEqual([]);
  });
});

describe('log entry points refuse hostile arguments without throwing', () => {
  const r = emptyReplica('dev-a');
  it('write with a proxy as fields', () => {
    const w = write(r, 'c', 'x', throwingProxy as never);
    expect(w.ok).toBe(false);
    expect(write(r, 'c', 'x', revoked as never).ok).toBe(false);
  });
  it('merge of a non-list or non-objects changes nothing', () => {
    for (const bad of [null, undefined, 5, 'x', {}, new Set(), revokedArray]) {
      const m = merge(r, bad as never);
      expect(m.applied).toBe(0);
      expect(m.replica).toBe(r);
      expect(m.held).toEqual([]);
    }
    for (const item of [null, 5, 'x', undefined, throwingProxy]) {
      expect(merge(r, [item] as never).applied).toBe(0);
    }
  });
  it('missingFor with a non-object stand', () => {
    for (const bad of [null, undefined, 5, 'x']) {
      expect(missingFor(r, bad as never)).toEqual([]);
    }
  });
});
