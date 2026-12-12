// audit 65: the stand every envelope carries counts in the size budget; a replica of many devices
// answers `stand-too-large` (not `change-too-large`), a small one still seals.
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

function withDevices(n: number): Replica {
  const w = write(emptyReplica('me'), 'times', 'r', { t: 'x' });
  if (!w.ok) throw new Error(w.reason);
  const vector: Record<string, number> = { ...w.replica.vector };
  for (let i = 0; i < n; i += 1) vector[`device-${String(i).padStart(32, '0')}`] = 5;
  return { ...w.replica, vector };
}

describe('audit 65: the stand in the size budget', () => {
  it('seals with a stand of 40 devices', async () => {
    const r = await seal(withDevices(40));
    expect(r).toMatchObject({ ok: true, changes: 1 });
  });
  it('answers stand-too-large for a stand of 300 devices', async () => {
    const r = await seal(withDevices(300));
    expect(r).toMatchObject({ ok: false, reason: 'stand-too-large' });
  });
});
