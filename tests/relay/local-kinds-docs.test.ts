import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { LOCAL_KINDS } from '../../src/relay/kinds.ts';

describe('local kinds are documented', () => {
  const doc = readFileSync(new URL('../../docs/relay-protocol.md', import.meta.url), 'utf8');
  it.each(Object.keys(LOCAL_KINDS))('`%s` is mentioned in backticks', (kind) => {
    expect(doc).toContain('`' + kind + '`');
  });
});
