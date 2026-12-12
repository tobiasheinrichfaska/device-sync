// audit 54: `wipe()` on a store that was closed before still removes every record.
import { describe, expect, it } from 'vitest';
import { openKeyStore } from '../../src/index.ts';
import { FakeIdb } from './fake-idb.ts';

const DB = { name: 'device-sync-audit54' };

describe('keystore audit 54', () => {
  it('close() then wipe() leaves no record', async () => {
    const idb = new FakeIdb();
    const r = await openKeyStore(idb, DB);
    if (!r.ok) throw new Error(r.reason);
    const store = r.value;
    await store.putText('a', '1');
    store.close();
    expect(await store.wipe()).toEqual({ ok: true, value: null });
    expect(idb.dbs.has(DB.name)).toBe(false);
    expect(idb.raw(DB.name, 'a')).toBeUndefined();
    // final: later calls answer closed
    expect(await store.wipe()).toEqual({ ok: false, reason: 'closed' });
  });

  it('a store closed by a version change from another tab can still be wiped', async () => {
    const idb = new FakeIdb();
    const r = await openKeyStore(idb, DB);
    if (!r.ok) throw new Error(r.reason);
    const store = r.value;
    await store.putText('a', '1');
    const upgrade = idb.open(DB.name, 2);
    upgrade.onupgradeneeded = () => {};
    await new Promise((resolve) => {
      upgrade.onsuccess = () => resolve(undefined);
    });
    expect(store.isOpen()).toBe(false);
    (upgrade.result as { close(): void }).close();
    expect(await store.wipe()).toEqual({ ok: true, value: null });
    expect(idb.raw(DB.name, 'a')).toBeUndefined();
  });
});
