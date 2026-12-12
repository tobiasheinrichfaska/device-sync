/**
 * Fuzz-audit findings: the scan for duplicate keys is linear and refuses a depth bomb at once; the
 * texts devices exchange have one spelling; the strict readers never throw on wrong-typed arguments
 * or options; `readChunk` hands out a copy.
 */
import { describe, expect, it } from 'vitest';
import { hasDuplicateKeys, MAX_JSON_DEPTH } from '../../src/core/json.ts';
import { readChannelBody, writeChannelBody } from '../../src/channel/index.ts';
import {
  parseSnapshotText,
  parseSyncMessageText,
  readReplicaText,
  type ParseOptions,
} from '../../src/log/index.ts';
import { readExchangePayload, readPacket, readStandMemory } from '../../src/sync/index.ts';
import { chunkMessage, readChunk } from '../../src/transfer/index.ts';

const enc = new TextEncoder();
const timed = <T>(f: () => T): { out: T; ms: number } => {
  const t = performance.now();
  const out = f();
  return { out, ms: performance.now() - t };
};
const LIMIT_MS = 250;

describe('depth bombs and duplicate keys are bounded', () => {
  const unclosed = '{"a":'.repeat(1_500_000); // 7.5 MB
  const closedArrays = '['.repeat(1_800_000) + ']'.repeat(1_800_000); // 3.6 MB
  const closedObjects = '{"a":'.repeat(700_000) + '1' + '}'.repeat(700_000);

  it('the scan refuses deep nesting in linear, small time', () => {
    for (const text of [unclosed, closedArrays, closedObjects]) {
      const { out, ms } = timed(() => hasDuplicateKeys(text));
      expect(out).toBe(true);
      expect(ms).toBeLessThan(50);
    }
  });

  it('the cap is exact and ordinary texts still pass', () => {
    const nest = (n: number) => '['.repeat(n) + ']'.repeat(n);
    expect(hasDuplicateKeys(nest(MAX_JSON_DEPTH))).toBe(false);
    expect(hasDuplicateKeys(nest(MAX_JSON_DEPTH + 1))).toBe(true);
    expect(hasDuplicateKeys('{"a":1,"b":{"a":2},"c":[{"a":1},{"a":1}]}')).toBe(false);
    expect(hasDuplicateKeys('{"a":1,"b":2,"a":3}')).toBe(true);
    expect(hasDuplicateKeys('{"a":1,"\\u0061":3}')).toBe(true);
    expect(hasDuplicateKeys('["a","a",{"a":"a"}]')).toBe(false);
  });

  it('the readers refuse a bomb at their size cap in bounded time', () => {
    const big = enc.encode(unclosed);
    const cases: (() => unknown)[] = [
      () => readChannelBody(big.subarray(0, 4_000_000)),
      () => readChannelBody(enc.encode('{"v":1,"stand":' + closedArrays.slice(0, 3_000_000))),
      () => readExchangePayload('app', big, {}, () => true),
      () => readPacket('app', enc.encode('{"m":"x","r":' + closedArrays), {}),
      () => parseSnapshotText(closedArrays),
      () => parseSyncMessageText(closedArrays),
      () => readReplicaText(closedArrays, { appId: 'app' } as never),
    ];
    for (const f of cases) {
      const { out, ms } = timed(f);
      expect(out === undefined || (out as { ok?: boolean }).ok === false).toBe(true);
      expect(ms).toBeLessThan(LIMIT_MS);
    }
  });
});

describe('texts between devices have one spelling', () => {
  const stand = '{"t":"stand","vector":{},"tips":{}}';
  it('a sync message: spaces and a reordered outer frame are refused', () => {
    expect(parseSyncMessageText(stand)).toBeDefined();
    expect(parseSyncMessageText('{"t":"stand", "vector":{},"tips":{}}')).toBeUndefined();
    expect(parseSyncMessageText(' ' + stand)).toBeUndefined();
    expect(parseSyncMessageText('{"vector":{},"t":"stand","tips":{}}')).toBeUndefined();
    expect(
      parseSyncMessageText('{"t":"done","fingerprint":"' + '0'.repeat(32) + '","vector":{}}'),
    ).toBeUndefined();
    expect(
      parseSyncMessageText('{"t":"done","vector":{},"fingerprint":"' + '0'.repeat(32) + '"}'),
    ).toBeDefined();
    expect(parseSyncMessageText('{"t":"changes","last":true,"changes":[]}')).toBeUndefined();
    expect(parseSyncMessageText('{"t":"changes","changes":[],"last":true}')).toBeDefined();
  });

  it('a channel body: spaces are refused', () => {
    const body = writeChannelBody({}, []);
    expect(readChannelBody(body)).toBeDefined();
    const spaced = enc.encode(new TextDecoder().decode(body).replace('"stand":', '"stand": '));
    expect(readChannelBody(spaced)).toBeUndefined();
    const reordered = enc.encode('{"v":1,"changes":[],"stand":{}}');
    expect(readChannelBody(reordered)).toBeUndefined();
  });

  it('a snapshot text: reordered or spaced outer frame is refused before reading', () => {
    expect(parseSnapshotText('{"v":1, "set":"x"}')).toBeUndefined();
    expect(parseSnapshotText('{"set":"x","v":1}')).toBeUndefined();
  });
});

// A hostile host object: a getter that throws, a null, a number, an array in every position.
const throwing = (): object =>
  new Proxy({}, { get: () => { throw new Error('boom'); }, getPrototypeOf: () => { throw new Error('boom'); } }); // prettier-ignore
const odd: unknown[] = [null, undefined, 0, 1.5, 'x', [], [1], true, () => 1, throwing()];

describe('strict readers never throw on wrong-typed arguments', () => {
  const bytes = writeChannelBody({}, []);
  const noThrow = (f: () => unknown): void => {
    expect(f).not.toThrow();
  };

  it('readChannelBody', () => {
    for (const x of odd) {
      noThrow(() => readChannelBody(x));
      noThrow(() => readChannelBody(bytes, x as ParseOptions));
      noThrow(() => readChannelBody(bytes, { limits: x } as ParseOptions));
    }
    expect(readChannelBody(bytes, null as never)).toBeUndefined();
  });

  it('readExchangePayload', () => {
    for (const x of odd) {
      noThrow(() => readExchangePayload('app', x as never, {}, () => true));
      noThrow(() => readExchangePayload('app', bytes, x as never, () => true));
      noThrow(() => readExchangePayload(x as never, bytes, {}, () => true));
      noThrow(() => readExchangePayload('app', bytes, {}, x as never));
    }
    expect(readExchangePayload('app', null as never, {}, () => true)).toBeUndefined();
    expect(readExchangePayload('app', bytes, null as never, () => true)).toBeUndefined();
  });

  it('readPacket, readStandMemory, readReplicaText, the log text readers', () => {
    for (const x of odd) {
      noThrow(() => readPacket('app', x));
      noThrow(() => readPacket('app', bytes, x as never));
      noThrow(() => readPacket('app', bytes, {}, x as never));
      noThrow(() => readPacket('app', bytes, {}, undefined, x as never));
      noThrow(() => readStandMemory(x));
      noThrow(() => readStandMemory({}, x as never));
      noThrow(() => readReplicaText(x, { appId: 'app' } as never));
      noThrow(() => readReplicaText('{}', x as never));
      noThrow(() => parseSyncMessageText(x));
      noThrow(() => parseSyncMessageText(stand(), x as never));
      noThrow(() => parseSnapshotText(x));
      noThrow(() => parseSnapshotText('{}', x as never));
      noThrow(() => readChunk(x));
    }
    expect(readReplicaText('{}', null as never)).toEqual({ ok: false, reason: 'not-an-object' });
    expect(readStandMemory({}, null as never)).toBeUndefined();
    expect(readPacket('app', bytes, null as never)).toBeUndefined();
  });
});
function stand(): string {
  return '{"t":"stand","vector":{},"tips":{}}';
}

describe('readChunk hands out a copy', () => {
  it('the data does not alias the caller buffer', () => {
    const made = chunkMessage(7, new Uint8Array([1, 2, 3, 4, 5]));
    if (!made.ok) throw new Error('chunk');
    const chunk = made.value[0] as Uint8Array;
    const read = readChunk(chunk);
    expect(read.ok).toBe(true);
    if (!read.ok) return;
    const before = [...read.value.data];
    chunk.fill(0xee);
    expect([...read.value.data]).toEqual(before);
    expect(read.value.data.buffer).not.toBe(chunk.buffer);
  });
});
