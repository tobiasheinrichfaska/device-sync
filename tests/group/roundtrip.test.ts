import { describe, expect, it } from 'vitest';
import {
  addGroupKey,
  emptyGroupState,
  readGroupState,
  storeGroupState,
  type GroupKey,
  type GroupState,
} from '../../src/group/index.ts';
import { deriveKeyId } from '../../src/group/derive.ts';
import { parseStateShape } from '../../src/group/wire.ts';
import { APP, prng } from './helpers.ts';

const ids = ['aa', 'bb', 'cc', 'dd', 'ee', 'zz-dev'];

describe('every state addKey produces is readable after a restart', () => {
  it('a signer holding 2 own and 8 forwarded keys cannot reach 11 by a relabel', async () => {
    let s: GroupState = emptyGroupState('main');
    const mk = async (n: number, author: string, signers: string[]): Promise<GroupKey> => {
      const key = Buffer.alloc(32, n).toString('base64url');
      const kid = await deriveKeyId(APP, 'main', 1, Buffer.alloc(32, n));
      return { epoch: 1, author, kid, key, audience: [author], signers };
    };
    const add = (k: GroupKey): void => {
      const r = addGroupKey(s, k);
      if (r.ok) s = r.state;
    };
    add(await mk(1, 'S', ['S']));
    add(await mk(2, 'S', ['S']));
    for (let i = 3; i < 11; i++) add(await mk(i, 'zz-dev', ['S']));
    add(await mk(3, 'S', ['S'])); // relabel one forwarded key to S
    add(await mk(11, 'zz-dev', ['S']));
    add(await mk(12, 'zz-dev', ['S']));
    const back = await readGroupState(APP, storeGroupState(APP, s));
    expect(back).toEqual(s);
  });

  it('300 random sequences with repeats, relabels and several signers stay readable after every add (parser every add, full read every tenth run)', async () => {
    for (let run = 0; run < 300; run++) {
      const rnd = prng(1000 + run);
      const pick = <T>(a: readonly T[]): T => a[Math.floor(rnd() * a.length)] as T;
      let s: GroupState = emptyGroupState('main');
      for (let i = 0; i < 120; i++) {
        const n = 1 + Math.floor(rnd() * 30);
        const author = pick(ids);
        const signers = [...new Set([pick(ids), ...(rnd() < 0.3 ? [pick(ids)] : [])])].sort();
        const raw = Buffer.alloc(32, n);
        const k: GroupKey = {
          epoch: 1 + Math.floor(rnd() * 2),
          author,
          kid: await deriveKeyId(APP, 'main', 1, raw),
          key: raw.toString('base64url'),
          audience: [author],
          signers,
        };
        const kid = await deriveKeyId(APP, 'main', k.epoch, raw);
        const r = addGroupKey(s, { ...k, kid });
        if (!r.ok) continue;
        s = r.state;
        // the parser is the whole check but the key ids; they are derived from the key, checked at the end
        expect(parseStateShape(APP, storeGroupState(APP, s)), `run ${run} add ${i}`).toBeDefined();
      }
      if (run % 10 === 0) {
        expect(await readGroupState(APP, storeGroupState(APP, s))).toEqual(s);
      }
    }
  }, 120_000);
});
