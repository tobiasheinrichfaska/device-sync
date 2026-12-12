// The README quick start, verbatim in spirit: if this test changes, change the README too.
import { expect, it } from 'vitest';
import {
  emptyReplica,
  fingerprint,
  findRecord,
  generateDeviceKeys,
  insertSignatures,
  receiveJudged,
  signOwnChanges,
  startSession,
  valuesOf,
  write,
  type KeySource,
  type Replica,
} from '../src/index.ts';

it('README quick start: keys, write, sign, exchange, converge', async () => {
  const APP = 'notesapp';
  const SET = 'main';

  // 1. Every device has its own keys (private halves are not extractable).
  const keys = { a: await generateDeviceKeys(), b: await generateDeviceKeys() };
  // Which public key belongs to which device is the trust layer's job; here we simply know it.
  const keySource: KeySource = {
    keyFor: (device) =>
      device === 'a' || device === 'b' ? keys[device].signing.publicKey : undefined,
  };

  // 2. Each device writes to its own replica (an immutable value; every write returns a new one).
  const first = write(emptyReplica('a'), 'notes', 'n1', { title: 'Hello' });
  if (!first.ok) throw new Error(first.reason);
  const second = write(emptyReplica('b'), 'notes', 'n2', { title: 'World' });
  if (!second.ok) throw new Error(second.reason);

  // 3. Sign the device's own changes before they leave the device.
  const sign = async (replica: Replica, device: 'a' | 'b'): Promise<Replica> =>
    insertSignatures(
      replica,
      await signOwnChanges(APP, keys[device].signing.privateKey, replica, SET),
    );
  let a = await sign(first.replica, 'a');
  let b = await sign(second.replica, 'b');

  // 4. Exchange: both sides open a session, send JSON messages, judge and merge what arrives.
  const judge = (ownDevice: string) => ({ appId: APP, dataSet: SET, keys: keySource, ownDevice });
  const sa = startSession(a);
  const sb = startSession(b);
  let sessionA = sa.session;
  let sessionB = sb.session;
  a = sa.replica;
  b = sb.replica;
  let toB: unknown[] = sa.send.map((m) => JSON.parse(JSON.stringify(m)));
  let toA: unknown[] = sb.send.map((m) => JSON.parse(JSON.stringify(m)));
  while (toA.length > 0 || toB.length > 0) {
    const inA = toA.splice(0);
    const inB = toB.splice(0);
    for (const message of inA) {
      const step = await receiveJudged(sessionA, a, message, judge('a'));
      sessionA = step.session;
      a = step.replica;
      toB.push(...step.send.map((m) => JSON.parse(JSON.stringify(m))));
    }
    for (const message of inB) {
      const step = await receiveJudged(sessionB, b, message, judge('b'));
      sessionB = step.session;
      b = step.replica;
      toA.push(...step.send.map((m) => JSON.parse(JSON.stringify(m))));
    }
  }

  // 5. Both devices hold the same data.
  expect(fingerprint(a)).toBe(fingerprint(b));
  const note = findRecord(a, 'notes', 'n2');
  expect(note && valuesOf(note)).toEqual({ title: 'World' });
});
