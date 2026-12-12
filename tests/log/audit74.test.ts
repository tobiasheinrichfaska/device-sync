// audit 74: the depth ceiling leaves room for the wrapper around a value, so a value written at the
// ceiling survives the text readers (sync message, stored replica, snapshot).
import { describe, expect, it } from 'vitest';
import { generateDeviceKeys } from '../../src/core/index.ts';
import {
  emptyReplica,
  insertSignatures,
  parseSnapshotText,
  parseSyncMessageText,
  pieces,
  readReplicaText,
  resolveLimits,
  signOwnChanges,
  snapshot,
  storeReplica,
  write,
} from '../../src/log/index.ts';
import { MAX_VALUE_DEPTH } from '../../src/log/limits.ts';

const nested = (depth: number): unknown => {
  let v: unknown = 'x';
  for (let i = 0; i < depth; i += 1) v = [v];
  return v;
};
const limits = { maxDepth: 1000 };

describe('audit 74: the deepest value survives the readers', () => {
  it('the ceiling is 56', () => {
    expect(MAX_VALUE_DEPTH).toBe(56);
    expect(resolveLimits(limits).maxDepth).toBe(56);
  });

  it('a value at the ceiling is read back from a sync message, a stored replica and a snapshot', async () => {
    const keys = await generateDeviceKeys();
    const w = write(
      emptyReplica('a'),
      'items',
      'x',
      { f: nested(MAX_VALUE_DEPTH) },
      {},
      { limits },
    );
    expect(w.ok).toBe(true);
    if (!w.ok) return;
    const signedLog = await signOwnChanges('app', keys.signing.privateKey, w.replica, 'main');
    const replica = insertSignatures(w.replica, signedLog);

    const [piece] = pieces(replica.log, { limits });
    expect(parseSyncMessageText(JSON.stringify(piece), { limits })).toBeDefined();

    let text = '';
    const stored = await storeReplica(
      (t) => {
        text = t;
      },
      replica,
      { limits },
    );
    expect(stored.ok).toBe(true);
    const back = readReplicaText(text, { device: 'a', limits });
    expect(back.ok).toBe(true);

    const snap = await snapshot(replica, {
      appId: 'app',
      dataSet: 'main',
      signingKey: keys.signing.privateKey,
      limits,
    });
    expect(snap.ok).toBe(true);
    if (snap.ok) expect(parseSnapshotText(JSON.stringify(snap.snapshot), { limits })).toBeDefined();
  });
});
