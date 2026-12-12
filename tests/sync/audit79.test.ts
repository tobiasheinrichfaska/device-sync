import { describe, expect, it } from 'vitest';
import { readPacket } from '../../src/sync/index.ts';
import { DEFAULT_DEVICE_ID } from '../../src/log/index.ts';
import { APP } from './helpers.ts';

const behind = (id: string): Uint8Array =>
  new TextEncoder().encode(
    `{"m":"${APP}-sync:2","r":"0123456789abcdef","s":"main","behind":[${JSON.stringify(id)}]}`,
  );

describe('audit 79: `behind` device ids use the log parsers default', () => {
  it('takes an id up to 80 characters of the log alphabet, like the log readers', () => {
    const id = 'd'.repeat(80);
    expect(DEFAULT_DEVICE_ID.test(id)).toBe(true);
    expect(readPacket(APP, behind(id))).toMatchObject({ kind: 'behind', devices: [id] });
    expect(readPacket(APP, behind('d'.repeat(70)))).toMatchObject({ kind: 'behind' });
  });
  it('refuses what the log readers refuse', () => {
    expect(readPacket(APP, behind('d'.repeat(81)))).toBeUndefined();
    expect(readPacket(APP, behind('bad id'))).toBeUndefined();
    expect(readPacket(APP, behind('é'))).toBeUndefined();
  });
  it('an app predicate still wins', () => {
    expect(readPacket(APP, behind('bad id'), { deviceId: () => true })).toMatchObject({
      kind: 'behind',
    });
  });
});
