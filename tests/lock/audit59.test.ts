// audit 59: a `remote` lock never takes the server's time for a device-clock reading.
import { describe, expect, it } from 'vitest';
import { DAY_MS, lockStart, lockStatus, recordLockContact } from '../../src/lock/index.ts';
import { PEER, SERVER, start } from './helpers.ts';

describe('remote lock needs the device-clock reading', () => {
  it('lockStart and recordLockContact answer bad-input without it', () => {
    expect(lockStart(SERVER, 100)).toEqual({ ok: false, reason: 'bad-input' });
    const s = start(SERVER, 0, 0);
    expect(recordLockContact(s, 'server', 1000)).toEqual({ ok: false, reason: 'bad-input' });
  });
  it('a server clock 3 h ahead with the device reading is no clock lock', () => {
    const h3 = 3 * 3_600_000;
    const s = start(SERVER, 1_000_000 + h3, 1_000_000);
    const r = recordLockContact(s, 'server', 1_000_000 + h3 + 1000, 1_001_000);
    expect(r.ok && r.counted).toBe(true);
    if (r.ok) expect(lockStatus(r.state, 1_001_000).status).toBe('ok');
  });
  it('other sources and device locks keep their defaults', () => {
    const s = start(SERVER, 0, 0);
    const o = recordLockContact(s, 'peer', 5);
    expect(o.ok && !o.counted).toBe(true);
    expect(lockStart(PEER, 5).ok).toBe(true);
    void DAY_MS;
  });
});
