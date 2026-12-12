// Pins what the strict change reader does NOT promise: `parseChange` reads an object, so the order of
// its members (and white space around them in a text) is not part of what it checks. Safe because every
// signature, check value and hash link is computed from the parsed fields and the fixed signed text,
// never from the received bytes. Readers that compare text (removal notice) refuse white space and escapes only.
import { describe, expect, it } from 'vitest';
import { changeHead, changeLink } from '../../src/log/check.ts';
import { parseChange, type Change } from '../../src/log/index.ts';
import { readChannelBody, writeChannelBody } from '../../src/channel/index.ts';
import { DEVICE_COLLECTION, readRemovalNotice, writeRemovalNotice } from '../../src/trust/index.ts';

const utf8 = new TextEncoder();
const change: Change = {
  device: 'a',
  seq: 2,
  clock: 3,
  collection: DEVICE_COLLECTION,
  id: 'r1',
  kind: 'set',
  fields: { title: 'x' },
  knew: {},
  check: 'A'.repeat(43),
  prev: 'B'.repeat(43),
  sig: 'C'.repeat(86),
};
const reversed = (c: Change): Record<string, unknown> =>
  Object.fromEntries(Object.entries(c).reverse());

describe('member order of a change', () => {
  it('parseChange accepts any member order and gives one canonical object', () => {
    const parsed = parseChange(reversed(change));
    expect(parsed).toBeDefined();
    expect(parsed).toEqual(parseChange(change));
    expect(Object.keys(parsed ?? {})).toEqual(Object.keys(parseChange(change) ?? {}));
  });

  it('the head and the link depend on the parsed fields, not on the received order', () => {
    const a = parseChange(change);
    const b = parseChange(reversed(change));
    expect(a && b).toBeTruthy();
    if (!a || !b) return;
    expect(changeHead(b)).toEqual(changeHead(a));
    expect(changeLink(a)).toBeDefined();
    expect(changeLink(b)).toBe(changeLink(a));
  });

  it('a channel body with changes in another member order reads to the same value', () => {
    const body = writeChannelBody({ a: 2 }, [change]);
    const text = new TextDecoder().decode(body);
    const other = `{"v":1,"stand":{"a":2},"changes":[${JSON.stringify(reversed(change))}]}`;
    expect(other).not.toBe(text);
    expect(readChannelBody(body)).toBeDefined();
    expect(readChannelBody(utf8.encode(other))).toEqual(readChannelBody(body));
  });

  it('the removal notice compares white space and escapes, not the order inside a change', () => {
    const good = writeRemovalNotice('app', [change]);
    expect(readRemovalNotice('app', good)).toEqual([parseChange(change)]);
    const text = new TextDecoder().decode(good);
    const reordered = text.replace(JSON.stringify(change), JSON.stringify(reversed(change)));
    expect(reordered).not.toBe(text);
    expect(readRemovalNotice('app', utf8.encode(reordered))).toEqual(
      readRemovalNotice('app', good),
    );
    // white space is a second spelling and is refused
    expect(
      readRemovalNotice('app', utf8.encode(text.replace('"changes":', '"changes": '))),
    ).toBeUndefined();
  });
});
