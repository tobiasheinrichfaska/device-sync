// audit 68: `Limits.maxDepth` has a ceiling (the readers' JSON depth), so a raised override can no
// longer let a value through that the canonical form (and so signing and judging) throws on.
import { beforeAll, describe, expect, it } from 'vitest';
import { generateDeviceKeys } from '../../src/core/index.ts';
import {
  LIMITS,
  emptyReplica,
  insertSignatures,
  readChanges,
  receiveJudged,
  startSession,
  resolveLimits,
  signOwnChanges,
  write,
  type JudgeOptions,
  type Change,
} from '../../src/log/index.ts';
import { MAX_VALUE_DEPTH } from '../../src/log/limits.ts';
import { written } from './helpers.ts';

const nested = (depth: number): unknown => {
  let v: unknown = 'x';
  for (let i = 0; i < depth; i += 1) v = [v];
  return v;
};

let pair: CryptoKeyPair;
beforeAll(async () => {
  pair = (await generateDeviceKeys()).signing;
});

describe('audit 68: maxDepth ceiling', () => {
  it('resolveLimits lowers an override above the JSON depth and keeps the default', () => {
    expect(LIMITS.maxDepth).toBe(6);
    expect(resolveLimits().maxDepth).toBe(6);
    expect(resolveLimits({ maxDepth: 1000 }).maxDepth).toBe(MAX_VALUE_DEPTH);
    expect(resolveLimits({ maxDepth: MAX_VALUE_DEPTH }).maxDepth).toBe(MAX_VALUE_DEPTH);
    expect(resolveLimits({ maxDepth: 10 }).maxDepth).toBe(10);
  });

  it('local writing answers a code for a value nested 600 deep, never throws', () => {
    const r = write(
      emptyReplica('a'),
      'items',
      'x',
      { f: nested(600) },
      {},
      {
        limits: { maxDepth: 1000 },
      },
    );
    expect(r.ok).toBe(false);
    // a value at the ceiling is still written
    const fine = write(
      emptyReplica('a'),
      'items',
      'y',
      { f: nested(MAX_VALUE_DEPTH) },
      {},
      {
        limits: { maxDepth: 1000 },
      },
    );
    expect(fine.ok).toBe(true);
  });

  it('judging a change with a value nested 520 deep refuses instead of throwing', async () => {
    let a = written(emptyReplica('a'), 'r', { f: 'v' });
    a = insertSignatures(a, await signOwnChanges('app', pair.privateKey, a, 'main'));
    const change = JSON.parse(JSON.stringify(a.log[0])) as Change & {
      fields: Record<string, unknown>;
    };
    change.fields = { f: nested(520) };
    const options: JudgeOptions = {
      appId: 'app',
      dataSet: 'main',
      keys: { keyFor: () => pair.publicKey },
      ownDevice: 'b',
    };
    const res = await readChanges(emptyReplica('b'), [change], options);
    expect(res.rejected).toBeGreaterThan(0);
    // and through the session reader with a raised limit
    const step = await receiveJudged(
      startSession(emptyReplica('b')).session,
      emptyReplica('b'),
      { t: 'changes', changes: [change], last: true },
      options,
      { limits: { maxDepth: 1000 } },
    );
    expect(step.replica.log.length).toBe(0);
  });
});
