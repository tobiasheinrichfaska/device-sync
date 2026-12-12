// Reason codes that no per-layer docs test ties to a table: each must be written in its document.
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const doc = (name: string): string =>
  readFileSync(new URL(`../docs/${name}`, import.meta.url), 'utf8');
const src = (name: string): string =>
  readFileSync(new URL(`../src/${name}`, import.meta.url), 'utf8');

const CASES: readonly { docFile: string; srcFile: string; codes: readonly string[] }[] = [
  {
    docFile: 'wire-format.md',
    srcFile: 'core/keyExport.ts',
    codes: ['wrong-keys'],
  },
  {
    docFile: 'wire-format.md',
    srcFile: 'log/signing.ts',
    codes: ['session-changes', 'session-chars', 'bad-clock'],
  },
  {
    docFile: 'wire-format.md',
    srcFile: 'trust/invitation.ts',
    codes: [
      'bad-introduction',
      'bad-inviter',
      'bad-proof',
      'bad-relay-invitation',
      'too-large',
      'bad-time',
      'no-invitation',
      'own-device',
      'private-role',
      'wrong-inviter',
    ],
  },
  {
    docFile: 'wire-format.md',
    srcFile: 'trust/devices.ts',
    codes: ['bad-relay-id', 'write-refused', 'bad-keys'],
  },
  {
    docFile: 'sync.md',
    srcFile: 'relay/framing.ts',
    codes: ['count-mismatch', 'conflicting-duplicate', 'too-many-senders', 'bad-app'],
  },
  {
    docFile: 'wire-format.md',
    srcFile: 'trust/known.ts',
    codes: ['bad-since', 'bad-check-code', 'bad-name'],
  },
  { docFile: 'sync.md', srcFile: 'trust/removal.ts', codes: ['not-removed'] },
  { docFile: 'channel.md', srcFile: 'channel/seal.ts', codes: ['stand-too-large'] },
  { docFile: 'sync.md', srcFile: 'sync/wire.ts', codes: ['stale-snapshot'] },
  {
    docFile: 'transfer.md',
    srcFile: 'transfer/direct-network.ts',
    codes: ['same-network', 'translated'],
  },
  {
    docFile: 'group.md',
    srcFile: 'sync/groupAdapter.ts',
    codes: ['not-lead', 'not-needed', 'no-key'],
  },
];

describe('reason codes are written in the documents', () => {
  for (const c of CASES) {
    it(`${c.docFile}: ${c.codes.join(', ')}`, () => {
      const d = doc(c.docFile);
      const s = src(c.srcFile);
      for (const code of c.codes) {
        expect(s.includes(`'${code}'`), `${code} is in ${c.srcFile}`).toBe(true);
        expect(d.includes(`\`${code}\``), `${code} is in ${c.docFile}`).toBe(true);
      }
    });
  }

  it('group and browser docs state that the old group record name is ignored', () => {
    for (const f of ['group.md', 'browser.md']) {
      const text = doc(f).replace(/\s+/g, ' ');
      expect(text).toContain('old record name');
      expect(text).toContain('silently ignored');
    }
  });
});
