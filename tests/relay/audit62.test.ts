// audit 62: a clock whose second count passes 12 digits is a signer fault (nothing is sent).
import { describe, expect, it } from 'vitest';
import { possessionValue } from '../../src/relay/possession.ts';
import { newSigner, r2Harness } from './helpers-r2.ts';
import { mintProof } from './helpers.ts';

describe('audit 62: possessionValue time bound', () => {
  it('refuses a time of more than 12 digits, takes the largest of 12', async () => {
    const { signer } = await newSigner();
    const o = { signer, method: 'POST', path: '/p', body: '{}', certificate: 'c' };
    expect(await possessionValue({ ...o, nowMs: 1e18 })).toBeUndefined();
    expect(await possessionValue({ ...o, nowMs: 1e15 })).toBeUndefined();
    expect(await possessionValue({ ...o, nowMs: 999_999_999_999_999 })).toMatch(/^999999999999\./);
    expect(await possessionValue({ ...o, nowMs: 1_000_000_000_000_000 })).toBeUndefined();
  });

  it('a clock in microseconds is signer-failed and nothing reaches the relay', async () => {
    const h0 = await r2Harness();
    let t = 0;
    const h = await r2Harness({ maxAttempts: 1, clock: () => t || h0.server.now() });
    const r = await h.client.enrol({ proof: await mintProof('alpha', h.server.now()) });
    expect(r.ok).toBe(true);
    t = 1e18;
    expect(await h.client.collect()).toMatchObject({ kind: 'signer-failed', class: 'retry' });
  });
});
