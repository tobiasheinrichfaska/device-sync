// Audit 50: the trust parsers refuse a byte order mark in front of the text.
import { describe, expect, it } from 'vitest';
import { parseMeetingCode, signMeetingCode } from '../../src/trust/index.ts';
import { APP, dev } from './helpers.ts';

describe('audit 50: no byte order mark', () => {
  it('a meeting code with a leading BOM is not read', async () => {
    const c = await dev('Phone C');
    const bytes = await signMeetingCode(
      { appId: APP },
      c.intro,
      'member',
      1_800_000_000_000,
      c.keys.signing.privateKey,
    );
    expect(parseMeetingCode({ appId: APP }, bytes)).toBeDefined();
    const bom = new Uint8Array([0xef, 0xbb, 0xbf, ...bytes]);
    expect(parseMeetingCode({ appId: APP }, bom)).toBeUndefined();
  });
});
