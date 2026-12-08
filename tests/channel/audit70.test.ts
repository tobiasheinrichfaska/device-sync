// audit 70 (F2): a lone change that is just too big for an envelope is `change-too-large`, not
// `stand-too-large`. The old test estimated what fits without the stand in UTF-16 characters and missed
// the envelope overhead (about 6900 estimated against about 5200 real characters of change JSON) and the
// UTF-8 size of non-ASCII text. Now the lone change is sealed with an empty stand to decide.
import { describe, expect, it } from 'vitest';
import { generateDeviceKeys, publicKeys } from '../../src/core/index.ts';
import { emptyReplica, write, type Replica } from '../../src/log/index.ts';
import { sealChannel } from '../../src/channel/index.ts';

const rand = (n: number): Uint8Array => crypto.getRandomValues(new Uint8Array(n));

async function seal(replica: Replica) {
  const author = await generateDeviceKeys();
  const reader = await publicKeys(await generateDeviceKeys());
  return sealChannel({
    appId: 'syncdemo',
    author: { device: replica.device, signing: author.signing.privateKey },
    channel: 'times',
    replica,
    readers: [reader.dh],
    day: '2026-12-08',
    random: rand,
  });
}

/** About `chars` characters of ASCII text in fields of at most 1000 (`maxText` is 2000). */
function ascii(chars: number): Record<string, string> {
  const out: Record<string, string> = {};
  for (let i = 0; i * 1000 < chars; i += 1)
    out[`f${i}`] = 'x'.repeat(Math.min(1000, chars - i * 1000));
  return out;
}

function withFields(fields: Record<string, unknown>, devices = 0): Replica {
  const w = write(emptyReplica('me'), 'times', 'r', fields);
  if (!w.ok) throw new Error(w.reason);
  const vector: Record<string, number> = { ...w.replica.vector };
  for (let i = 0; i < devices; i += 1) vector[`device-${String(i).padStart(32, '0')}`] = 5;
  return { ...w.replica, vector };
}

describe('audit 70: a lone change too large for an envelope', () => {
  it('seals an ASCII change of about 5100 characters with a one-device stand', async () => {
    const r = await seal(withFields(ascii(5000)));
    expect(r).toMatchObject({ ok: true, changes: 1 });
  });

  for (const size of [5500, 6000, 6800]) {
    it(`answers change-too-large for an ASCII change of about ${size} characters`, async () => {
      const r = await seal(withFields(ascii(size)));
      expect(r).toMatchObject({ ok: false, reason: 'change-too-large' });
    });
  }

  it('answers change-too-large for three fields of 1900 CJK characters (UTF-8 bytes count)', async () => {
    const cjk = '漢'.repeat(1900);
    const r = await seal(withFields({ a: cjk, b: cjk, c: cjk }));
    expect(r).toMatchObject({ ok: false, reason: 'change-too-large' });
  });

  it('still answers stand-too-large when the change fits alone but not beside the stand', async () => {
    // a stand of 60 devices (about 2800 characters) leaves the budget check passing; a change of
    // about 3100 characters fits an envelope alone but not together with that stand
    const r = await seal(withFields(ascii(3000), 60));
    expect(r).toMatchObject({ ok: false, reason: 'stand-too-large' });
  });
});
