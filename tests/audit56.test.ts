// Audit 56: stored log with a base is read back in causal order, openChannel ids and limits, repeatBlocks
// counts every due entry.
import { describe, expect, it } from 'vitest';
import { generateDeviceKeys, publicKeys } from '../src/core/index.ts';
import { openChannel, sealChannel } from '../src/channel/index.ts';
import {
  emptyReplica,
  merge,
  onSyncMessage,
  readReplica,
  replicaToStored,
  startSession,
  write,
  type Change,
  type Replica,
} from '../src/log/index.ts';
import { BLOCK_PLAN, noteBlock, repeatBlocks, type BlockPlanEntry } from '../src/relay/index.ts';

const rand = (n: number): Uint8Array => crypto.getRandomValues(new Uint8Array(n));

function must(r: ReturnType<typeof write>): Replica {
  if (!r.ok) throw new Error(r.reason);
  return r.replica;
}

/** What a session answers to a peer that holds `peer`. */
function answered(from: Replica, peer: Replica): readonly Change[] {
  const stand = startSession(peer).send[0]!;
  const step = onSyncMessage(startSession(from).session, from, stand, { signedOnly: false });
  const out: Change[] = [];
  for (const m of step.send) if (m.t === 'changes') out.push(...m.changes);
  return out;
}

describe('readReplica with a base keeps the log causal', () => {
  it('stored [a1,b1,b2,a2] with base {a:1,b:1}: a peer holding a1,b1 gets b2 and a2', () => {
    const a1 = must(write(emptyReplica('a'), 'c', 'x', { f: 1 }, { time: 1 }));
    let b = merge(emptyReplica('b'), a1.log).replica;
    b = must(write(b, 'c', 'y', { f: 1 }, { time: 2 }));
    b = must(write(b, 'c', 'z', { f: 1 }, { time: 3 }));
    let a = merge(a1, b.log).replica;
    a = must(write(a, 'c', 'z', { f: 2 }, { time: 4 }));
    expect(a.log.map((c) => `${c.device}${c.seq}`)).toEqual(['a1', 'b1', 'b2', 'a2']);
    expect(a.log[3]?.knew).toEqual({ b: 2 });
    const stored = { ...JSON.parse(JSON.stringify(replicaToStored(a))), base: { a: 1, b: 1 } };
    const read = readReplica(stored, { device: 'a' });
    if (!read.ok) throw new Error(read.reason);
    expect(read.replica.log.map((c) => `${c.device}${c.seq}`)).toEqual(['a1', 'b1', 'b2', 'a2']);
    const peer = merge(emptyReplica('p'), a.log.slice(0, 2)).replica;
    const got = answered(read.replica, peer).map((c) => `${c.device}${c.seq}`);
    expect(got.sort()).toEqual(['a2', 'b2']);
  });

  it('a stored log in a non-causal order is put in causal order', () => {
    const a1 = must(write(emptyReplica('a'), 'c', 'x', { f: 1 }, { time: 1 }));
    let b = merge(emptyReplica('b'), a1.log).replica;
    b = must(write(b, 'c', 'y', { f: 1 }, { time: 2 }));
    b = must(write(b, 'c', 'z', { f: 1 }, { time: 3 }));
    let a = merge(a1, b.log).replica;
    a = must(write(a, 'c', 'z', { f: 2 }, { time: 4 }));
    const shuffled = [a.log[3]!, a.log[2]!, a.log[1]!, a.log[0]!];
    const stored = {
      ...JSON.parse(JSON.stringify(replicaToStored(a))),
      log: JSON.parse(JSON.stringify(shuffled)),
      base: { a: 1, b: 1 },
    };
    const read = readReplica(stored, { device: 'a' });
    if (!read.ok) throw new Error(read.reason);
    const order = read.replica.log.map((c) => `${c.device}${c.seq}`);
    expect([...order].sort()).toEqual(['a1', 'a2', 'b1', 'b2']);
    const at = (n: string): number => order.indexOf(n);
    expect(at('a1')).toBeLessThan(at('a2'));
    expect(at('b1')).toBeLessThan(at('b2'));
    expect(at('b2')).toBeLessThan(at('a2'));
  });

  it('a chain of 8 devices (dK#2 knew d(K+1)#2) converges in one session after readReplica with a base', () => {
    const names = ['d1', 'd2', 'd3', 'd4', 'd5', 'd6', 'd7', 'd8'];
    let prev: Replica | undefined;
    // d8 first: each device merges what the next one wrote, then writes #1 elsewhere and #2 on the shared field
    for (const [i, name] of [...names].reverse().entries()) {
      let r = prev ? merge(emptyReplica(name), prev.log).replica : emptyReplica(name);
      r = must(write(r, 'c', `own-${name}`, { v: 1 }, { time: 10 + i * 2 }));
      r = must(write(r, 'c', 'shared', { f: name }, { time: 11 + i * 2 }));
      prev = r;
    }
    const all = prev as Replica;
    const second = all.log.filter((c) => c.seq === 2);
    expect(second.length).toBe(8);
    expect(second.filter((c) => c.knew !== undefined).length).toBeGreaterThanOrEqual(7);
    const base = Object.fromEntries(names.map((n) => [n, 1]));
    const stored = {
      ...JSON.parse(JSON.stringify(replicaToStored(all))),
      device: 'd1',
      base,
    };
    // the device `d1` holds the whole log: its own stored numbers are 1..2
    const read = readReplica(stored, { device: 'd1' });
    if (!read.ok) throw new Error(read.reason);
    const peer = merge(
      emptyReplica('p'),
      all.log.filter((c) => c.seq === 1),
    ).replica;
    expect(answered(read.replica, peer).length).toBe(8);
  });
});

describe('openChannel', () => {
  async function setup(limits?: { maxEnvelopeBytes?: number }) {
    const author = await generateDeviceKeys();
    const reader = await generateDeviceKeys();
    const authorPub = await publicKeys(author);
    const readerPub = await publicKeys(reader);
    let r = emptyReplica('dev-a');
    for (let i = 0; i < 20; i += 1) {
      r = must(write(r, 'times', `t${i}`, { text: 'x'.repeat(900) }, { time: i + 1 }));
    }
    const sealed = await sealChannel({
      appId: 'times',
      author: { device: 'dev-a', signing: author.signing.privateKey },
      channel: 'times:c',
      replica: r,
      readers: [readerPub.dh],
      day: '2027-01-15',
      random: rand,
      ...(limits ? { limits } : {}),
    });
    if (!sealed.ok) throw new Error(sealed.reason);
    return { author, reader, authorPub, sealed };
  }

  it('a text envelope that waits carries its real id', async () => {
    const { reader, sealed } = await setup();
    const env = sealed.envelopes[0]!;
    const out = await openChannel({
      appId: 'times',
      own: { device: 'dev-b', agreements: [reader.agreement] },
      envelopes: [env.text],
      authorKey: async () => undefined,
      keys: { keyFor: () => undefined },
      mayWrite: () => true,
    });
    expect(out.waiting).toEqual([{ id: env.id, code: 'unknown-author' }]);
  });

  it('raised envelope limits round trip when given on both sides', async () => {
    const limits = { maxEnvelopeBytes: 60_000 };
    const { author, reader, authorPub, sealed } = await setup(limits);
    expect(sealed.envelopes.length).toBe(1);
    const env = sealed.envelopes[0]!;
    expect(env.text.length).toBeGreaterThan(11_000);
    const common = {
      appId: 'times',
      own: { device: 'dev-b', agreements: [reader.agreement] },
      envelopes: [env.text],
      authorKey: async () => authorPub.sig,
      keys: { keyFor: () => author.signing.publicKey },
      mayWrite: () => true,
    };
    // without the limits on the opening side the envelope is too large for the reader
    const plain = await openChannel(common);
    expect(plain.taken).toEqual([]);
    expect(plain.rejected).toEqual([{ id: '', code: 'not-an-envelope' }]);
    const raised = await openChannel({ ...common, limits });
    expect(raised.rejected).toEqual([]);
    expect(raised.taken.map((t) => t.id)).toEqual([env.id]);
    expect(raised.applied).toBe(20);
  });
});

describe('repeatBlocks', () => {
  it('open counts every due entry, not only the 25 of a round', async () => {
    let plan: BlockPlanEntry[] = [];
    for (let i = 0; i < 100; i += 1) {
      plan = noteBlock(plan, {
        device: `geraet-${i.toString(16).padStart(32, '0')}`,
        today: '2027-01-01',
      });
    }
    const client = { block: async () => ({ ok: true as const, value: undefined }) };
    const out = await repeatBlocks(client as never, plan, { today: '2027-01-02', start: true });
    expect(out.reported).toBe(BLOCK_PLAN.perRound);
    expect(out.open).toBe(75);
  });
});
