// audit 55: sealChannel checks the channel name and the day before anything is signed.
import { describe, expect, it } from 'vitest';
import { generateDeviceKeys, openEnvelope, publicKeys } from '../../src/core/index.ts';
import { sealChannel } from '../../src/channel/index.ts';
import { emptyReplica, write } from '../../src/log/index.ts';

const rand = (n: number): Uint8Array => crypto.getRandomValues(new Uint8Array(n));

describe('sealChannel input checks come before signing', () => {
  it('a bad channel name or day leaves the replica unsigned; a valid retry is readable', async () => {
    const keys = await generateDeviceKeys();
    const reader = await generateDeviceKeys();
    const readerPub = (await publicKeys(reader)).dh;
    const out = write(emptyReplica('dev-a'), 'times', 't1', { text: 'x' }, { time: 1 });
    if (!out.ok) throw new Error(out.reason);
    const base = {
      appId: 'times',
      author: { device: 'dev-a', signing: keys.signing.privateKey },
      replica: out.replica,
      readers: [readerPub],
      random: rand,
    };
    for (const channel of ['a|b', '', 'x'.repeat(201)]) {
      const r = await sealChannel({ ...base, channel, day: '2027-01-15' });
      expect(r).toMatchObject({ ok: false, reason: 'bad-channel' });
      expect(r.replica).toBe(out.replica);
    }
    const d = await sealChannel({ ...base, channel: 'times:c', day: '2027-13-45' });
    expect(d).toMatchObject({ ok: false, reason: 'bad-day' });
    expect(d.replica).toBe(out.replica);
    const ok = await sealChannel({ ...base, channel: 'times:c', day: '2027-01-15' });
    if (!ok.ok) throw new Error(ok.reason);
    expect(ok.envelopes.length).toBeGreaterThan(0);
    const opened = await openEnvelope({
      appId: 'times',
      envelope: ok.envelopes[0]!,
      own: { agreement: reader.agreement },
      authorKey: async () => (await publicKeys(keys)).sig,
    });
    expect(opened).toMatchObject({ ok: true, from: 'dev-a', channel: 'times:c' });
  });
});
