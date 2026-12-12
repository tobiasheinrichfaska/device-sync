// A hook that answers with a rejected Promise must be refused (`invalid-rule-answer`) without leaving an
// unhandled rejection behind (Node ends the process on one by default).
import { beforeAll, describe, expect, it } from 'vitest';
import { generateDeviceKeys } from '../../src/core/index.ts';
import {
  emptyReplica,
  insertSignatures,
  readChanges,
  signOwnChanges,
  type Change,
  type JudgeOptions,
  type KeySource,
  type Replica,
} from '../../src/log/index.ts';
import { COL, removed, written } from './helpers.ts';

const APP = 'syncdemo';
const SET = 'main';
let pair: CryptoKeyPair;
beforeAll(async () => {
  pair = (await generateDeviceKeys()).signing;
});

const keys: KeySource = { keyFor: async () => pair.publicKey } as unknown as KeySource;
const judge = (extra: Partial<JudgeOptions>): JudgeOptions => ({
  appId: APP,
  dataSet: SET,
  keys,
  ownDevice: 'n',
  ...extra,
});

async function signedLog(withDelete: boolean): Promise<readonly Change[]> {
  let r: Replica = written(emptyReplica('x'), 'r1', { t: 'v' });
  if (withDelete) r = removed(r, COL, 'r1');
  return insertSignatures(r, await signOwnChanges(APP, pair.privateKey, r, SET)).log;
}

async function unhandled(run: () => Promise<void>): Promise<unknown[]> {
  const seen: unknown[] = [];
  const on = (e: unknown): void => void seen.push(e);
  process.on('unhandledRejection', on);
  try {
    await run();
    await new Promise((r) => setTimeout(r, 20));
  } finally {
    process.off('unhandledRejection', on);
  }
  return seen;
}
const late = (): never => Promise.reject(new Error('late')) as never;

describe('rejected Promises from hooks', () => {
  it('allowFinalDelete: refused, nothing unhandled', async () => {
    const log = await signedLog(true);
    const del = log.filter((c) => c.kind === 'delete');
    let rejections: readonly { reason: string }[] = [];
    const seen = await unhandled(async () => {
      const read = await readChanges(emptyReplica('n'), log, judge({ allowFinalDelete: late }));
      rejections = read.rejections;
    });
    expect(del.length).toBeGreaterThan(0);
    expect(rejections.map((r) => r.reason)).toContain('delete-not-allowed');
    expect(seen).toEqual([]);
  });

  it('allowFinalDelete that throws refuses instead of rejecting readChanges', async () => {
    const log = await signedLog(true);
    const read = await readChanges(
      emptyReplica('n'),
      log,
      judge({
        allowFinalDelete: () => {
          throw new Error('boom');
        },
      }),
    );
    expect(read.rejections.map((r) => r.reason)).toContain('delete-not-allowed');
  });

  it('fieldRules: refused, nothing unhandled', async () => {
    const log = await signedLog(false);
    let detail: string | undefined;
    const seen = await unhandled(async () => {
      const read = await readChanges(
        emptyReplica('n'),
        log,
        judge({ fieldRules: late as unknown as NonNullable<JudgeOptions['fieldRules']> }),
      );
      detail = read.rejections[0]?.detail;
    });
    expect(detail).toBe('invalid-rule-answer');
    expect(seen).toEqual([]);
  });

  it('rights hooks: refused, nothing unhandled', async () => {
    const log = await signedLog(true);
    for (const hook of ['mayWrite', 'allowFinalDelete', 'fieldRules'] as const) {
      let refused = 0;
      let detail: string | undefined;
      const seen = await unhandled(async () => {
        const read = await readChanges(
          emptyReplica('n'),
          log,
          judge({ allowFinalDelete: () => true, rights: { view: () => null, [hook]: late } }),
        );
        refused = read.rejections.length;
        detail = read.rejections[0]?.detail;
      });
      expect(refused, hook).toBeGreaterThan(0);
      expect(detail, hook).toBe('invalid-rule-answer');
      expect(seen, hook).toEqual([]);
    }
  });
});
