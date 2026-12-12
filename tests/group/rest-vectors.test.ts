// The committed vector of the group state at rest (tests/vectors/group-rest.json): a fixed throw-away wrap key,
// a fixed IV and a fixed state; the code and the independent reference must both produce the sealed text.
// Regenerate with GROUP_REST_VECTORS=write.
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
  openGroupState,
  readGroupState,
  sealGroupState,
  storeGroupState,
} from '../../src/group/index.ts';
import { refOpenState, refSealState } from './rest-reference.ts';

const FILE = new URL('../vectors/group-rest.json', import.meta.url);
const APP = 'vecapp';
const SET = 'set-one';
const hex = (b: Uint8Array): string => Buffer.from(b).toString('hex');
const bytes = (n: number, start: number): Uint8Array =>
  Uint8Array.from({ length: n }, (_, i) => (start + i * 7) & 255);
const wrapKey = (b: Uint8Array): Promise<CryptoKey> =>
  crypto.subtle.importKey('raw', new Uint8Array(b), 'AES-GCM', false, ['encrypt', 'decrypt']);

interface Vector {
  description: string;
  appId: string;
  dataSet: string;
  wrapKeyHex: string;
  ivHex: string;
  stateText: string;
  sealed: string;
  refused: { name: string; text: string; reason: string }[];
}

async function make(): Promise<Vector> {
  const stateText = storeGroupState(APP, {
    dataSet: SET,
    floor: 1,
    keys: [
      {
        epoch: 1,
        author: 'dev-a',
        key: Buffer.from(bytes(32, 3)).toString('base64url'),
        audience: ['dev-a', 'dev-b'],
        kid: '',
      },
    ],
  });
  const state = await readGroupState(APP, stateText);
  if (!state) throw new Error('state refused');
  const wk = bytes(32, 11);
  const iv = bytes(12, 5);
  const r = await sealGroupState(state, await wrapKey(wk), {
    appId: APP,
    random: () => new Uint8Array(iv),
  });
  if (!r.ok) throw new Error(r.reason);
  const flip = r.text.replace(/"ct":"(.)/, (_m, c: string) => `"ct":"${c === 'A' ? 'B' : 'A'}`);
  return {
    description:
      'Group state sealed at rest (grest, AES-256-GCM). The wrap key is a throw-away raw 32-byte key (wrapKeyHex), the 12-byte IV is the one `random(12)` returns (ivHex), the plaintext is stateText (the output of storeGroupState). `sealed` is the exact text sealGroupState writes: {"m":"<app>-grest:1","set":...,"iv":b64url,"ct":b64url}; the AES-GCM additional data binds the marker and the data set (see rest-reference.ts / docs/group.md). Every entry of `refused` must be refused by openGroupState (options appId and, where the reason is wrong-data-set, dataSet "other") with that reason.',
    appId: APP,
    dataSet: SET,
    wrapKeyHex: hex(wk),
    ivHex: hex(iv),
    stateText,
    sealed: r.text,
    refused: [
      { name: 'first ciphertext character changed', text: flip, reason: 'cannot-open' },
      { name: 'not a sealed text', text: stateText, reason: 'not-sealed' },
    ],
  };
}

describe('group state at rest vector', () => {
  it('is produced by the code and the independent reference and opens again', async () => {
    if (process.env['GROUP_REST_VECTORS'] === 'write' || !existsSync(FILE)) {
      writeFileSync(FILE, `${JSON.stringify(await make(), null, 2)}\n`);
    }
    const v = JSON.parse(readFileSync(FILE, 'utf8')) as Vector;
    const wk = Buffer.from(v.wrapKeyHex, 'hex');
    const iv = Buffer.from(v.ivHex, 'hex');
    expect(refSealState(v.appId, v.dataSet, wk, iv, v.stateText)).toBe(v.sealed);
    expect(refOpenState(v.appId, wk, v.sealed)).toBe(v.stateText);
    const key = await wrapKey(wk);
    const fresh = await readGroupState(v.appId, v.stateText);
    const r = await sealGroupState(fresh!, key, {
      appId: v.appId,
      random: () => new Uint8Array(iv),
    });
    expect(r).toEqual({ ok: true, text: v.sealed });
    const opened = await openGroupState(v.sealed, key, { appId: v.appId, dataSet: v.dataSet });
    expect(opened).toEqual({ ok: true, state: fresh });
    for (const c of v.refused) {
      const o = await openGroupState(c.text, key, { appId: v.appId, dataSet: v.dataSet });
      expect(o.ok ? 'ok' : o.reason, c.name).toBe(c.reason);
    }
    const other = await openGroupState(v.sealed, key, { appId: v.appId, dataSet: 'other' });
    expect(other.ok ? 'ok' : other.reason).toBe('wrong-data-set');
  });
});
