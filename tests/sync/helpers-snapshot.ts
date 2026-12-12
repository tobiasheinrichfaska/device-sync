// A shared setup for the snapshot tests: A and B write and agree; C starts from a snapshot of A (a pruned
// log, `Replica.base`); D is fresh and can only reach C.
import { catchUp, emptyReplica, snapshot } from '../../src/log/index.ts';
import type { SyncRelay, SnapshotConfig } from '../../src/sync/index.ts';
import { deviceKeySource, deviceNeverErase, type KnownDevice } from '../../src/trust/index.ts';
import {
  APP,
  SET,
  TRUST,
  note,
  notesOf,
  rounds,
  world,
  type Member,
  type World,
} from './helpers.ts';

export const trustC: SnapshotConfig = { trustProducer: () => true };

import { expect } from 'vitest';

export interface Scenario {
  readonly w: World;
  readonly a: Member;
  readonly c: Member;
  readonly d: Member;
  readonly expected: string;
}

/** A and B write (some fields many times, so a snapshot is shorter than the log); C starts from a snapshot of A. */
export async function scenario(
  opts: {
    relayWrap?: (m: SyncRelay, i: number) => SyncRelay;
    seed?: number;
    snapshotD?: SnapshotConfig | null;
    /** Extra records of this many characters each (a snapshot of many frames), and how many. */
    bulk?: { readonly count: number; readonly chars: number };
  } = {},
): Promise<Scenario> {
  const w = await world(['A', 'B', 'C', 'D'], {
    ...(opts.relayWrap ? { relayWrap: opts.relayWrap } : {}),
    seed: opts.seed ?? 21,
  });
  const [a, b, c, d] = w.members as [Member, Member, Member, Member];
  for (let i = 0; i < 4; i += 1) {
    note(a, 'n1', `a${i}`);
    note(b, 'n2', `b${i}`);
  }
  note(a, 'n3', 'three');
  for (let i = 0; i < (opts.bulk?.count ?? 0); i += 1) {
    note(a, `big${i}`, String.fromCharCode(97 + (i % 26)).repeat(opts.bulk?.chars ?? 0));
  }
  // the honest relay for the setup: A and B converge through the driver
  const saved = [a, b].map((m) => m.config.relay);
  [a, b].forEach((m) => {
    m.config = { ...m.config, relay: m.client };
  });
  await rounds(w, 10, [a, b]);
  [a, b].forEach((m, i) => {
    m.config = { ...m.config, relay: saved[i] as SyncRelay };
  });
  expect(notesOf(b)).toBe(notesOf(a));
  const made = await snapshot(a.replica, {
    appId: APP,
    dataSet: SET,
    signingKey: a.keys.signing.privateKey,
  });
  if (!made.ok) throw new Error(made.reason);
  const from = await catchUp(emptyReplica(c.id), made.snapshot, {
    judge: {
      appId: APP,
      dataSet: SET,
      ownDevice: c.id,
      neverErase: deviceNeverErase(TRUST.collection),
      keys: deviceKeySource({
        ...TRUST,
        direct: c.config.direct as KnownDevice[],
        own: { device: c.id, publicKey: c.keys.signing.publicKey },
      }),
    },
    trustProducer: () => true,
  });
  if (!from.ok) throw new Error(from.reason);
  c.replica = from.replica;
  expect(c.replica.log.length).toBeLessThan(a.replica.log.length);
  c.config = { ...c.config, snapshot: trustC };
  if (opts.snapshotD !== null) {
    d.config = { ...d.config, snapshot: opts.snapshotD ?? { trustProducer: (p) => p === c.id } };
  }
  return { w, a, c, d, expected: notesOf(a) };
}
