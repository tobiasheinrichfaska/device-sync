// Audit round 72: missingFor cuts the changes of other devices that name a rejected change in `knew`,
// as the session answer does.
import { describe, expect, it } from 'vitest';
import {
  emptyReplica,
  merge,
  mergeApproved,
  missingFor,
  type ApprovalDecision,
  type Change,
} from '../../src/log/index.ts';
import { written } from './helpers.ts';

const rejectFrom =
  (device: string) =>
  (c: Change): ApprovalDecision =>
    c.device === device ? 'reject' : 'apply';

describe('missingFor and a rejected change', () => {
  it('does not send a change that names a rejected change in knew', () => {
    const b = written(emptyReplica('b'), 'r', { v: 1 });
    const c = written(merge(emptyReplica('c'), b.log).replica, 'r', { v: 2 });
    const cChange = c.log.find((x) => x.device === 'c') as Change;
    expect(cChange.knew?.b).toBe(1);
    const a = mergeApproved(emptyReplica('a'), [...b.log, cChange], {
      hook: rejectFrom('b'),
    }).replica;
    const fresh = emptyReplica('x');
    const sent = missingFor(a, fresh.vector);
    expect(sent.some((x) => x.device === 'b' && x.kind !== 'redacted')).toBe(false);
    expect(sent.some((x) => x.device === 'b')).toBe(false);
    expect(sent.some((x) => x.device === 'c')).toBe(false);
  });
});
