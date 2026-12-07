import { describe, expect, it } from 'vitest';
import { emptyReplica, rehome, write } from '../../src/log/index.ts';

describe('rehome refuses the reserved names that writing refuses', () => {
  it.each(['__proto__', 'constructor', 'prototype'])('%s is a bad device', (name) => {
    expect(rehome(emptyReplica('dev1'), name)).toEqual({ ok: false, reason: 'bad-device' });
  });
  it('an ordinary id still works and can write', () => {
    const r = rehome(emptyReplica('dev1'), 'dev2');
    if (!r.ok) throw new Error(r.reason);
    expect(write(r.replica, 'c', 'r', { a: 1 }).ok).toBe(true);
  });
});
