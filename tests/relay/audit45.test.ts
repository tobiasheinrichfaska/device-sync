// Audit 45: `enrol` and `upgrade` answer `bad-argument` for non-object arguments.
import { describe, expect, it } from 'vitest';
import { RelayClient } from '../../src/relay/index.ts';
import { memoryStore } from './helpers-r2.ts';

describe('audit 45: enrol and upgrade argument checks', () => {
  const client = () =>
    new RelayClient({
      appId: 'multi',
      baseUrl: 'https://multi.example',
      store: memoryStore(),
      fetch: () => Promise.reject(new Error('no network')),
    } as never);
  it('enrol(non-object) and upgrade(null) are bad-argument', async () => {
    const c = client();
    for (const bad of [null, undefined, 'proof', 5, true]) {
      expect(await c.enrol(bad as never)).toMatchObject({ ok: false, kind: 'bad-argument' });
    }
    expect(await c.enrol({ proof: 'x' } as never, null as never)).toMatchObject({
      kind: 'bad-argument',
    });
    expect(await c.upgrade(null as never)).toMatchObject({ ok: false, kind: 'bad-argument' });
    expect(await c.upgrade({ role: 5 } as never)).toMatchObject({ kind: 'bad-argument' });
  });
});
