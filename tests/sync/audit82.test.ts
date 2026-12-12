// audit 82: two removed devices that name one relay id must not break collect or drop for ever.
import { describe, expect, it } from 'vitest';
import { insertSignatures, merge, emptyReplica, signOwnChanges } from '../../src/log/index.ts';
import { addDevice } from '../../src/trust/index.ts';
import {
  APP,
  SET,
  TRUST,
  note,
  removeFrom,
  rounds,
  step,
  text,
  world,
  type Member,
} from './helpers.ts';

async function scenario(shared: boolean, bSteps: boolean) {
  const w = await world(['A', 'B', 'C', 'D'], { outsiders: 3 });
  const [a, b, c, d] = w.members as [Member, Member, Member, Member];
  let r = a.replica;
  const specs: [Member, string][] = [
    [b, b.relayId],
    [c, shared ? b.relayId : c.relayId],
    [d, d.relayId],
  ];
  for (const [m, relayId] of specs) {
    const out = addDevice(r, TRUST, m.intro, 'member', { time: 1, by: 'A' }, { relayId });
    if (!out.ok) throw new Error(out.reason);
    r = out.replica;
  }
  r = insertSignatures(r, await signOwnChanges(APP, a.keys.signing.privateKey, r, SET));
  a.replica = r;
  for (const m of [b, c, d]) m.replica = merge(emptyReplica(m.id), r.log).replica;
  // everybody learns the device list first
  await rounds(w, 4, bSteps ? [a, b, d] : [a, d]);
  removeFrom(a, b);
  removeFrom(a, c);
  note(a, 'n1', 'hello');
  await rounds(w, 10, bSteps ? [a, b, d] : [a, d]);
  return { w, a, b, c, d };
}

describe('audit 82: removed devices sharing a relay id', () => {
  it('control: distinct relay ids deliver the note to D', async () => {
    const { a, d } = await scenario(false, false);
    expect(text(d, 'n1')).toBe('hello');
    expect(a.reports.flatMap((r) => Object.keys(r.dropped))).not.toContain('collect-failed');
  });

  it('a shared relay id does not make collect fail', async () => {
    const { a, d } = await scenario(true, false);
    const codes = a.reports.flatMap((r) => r.events.map((e) => `${e.code}:${e.detail ?? ''}`));
    expect(codes.some((x) => x.startsWith('collect-failed'))).toBe(false);
    expect(text(d, 'n1')).toBe('hello');
  });

  it('a shared relay id that is present does not discard drops (notice and peer frames)', async () => {
    const { a, d } = await scenario(true, true);
    const codes = a.reports.flatMap((r) => Object.keys(r.dropped));
    expect(codes).not.toContain('drop-failed');
    expect(text(d, 'n1')).toBe('hello');
    void step;
  });
});
