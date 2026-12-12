// Audit 50: a certificate end that is no calendar day is refused (never stored, never thrown).
import { describe, expect, it } from 'vitest';
import { readUpgradeAnswer } from '../../src/relay/index.ts';
import { DEV, FAKE_KEY, J, certText, ticketText } from './helpers-r2.ts';

describe('audit 50: certificate end out of the calendar', () => {
  it('readUpgradeAnswer refuses an end that gives no calendar day, even a huge one', () => {
    for (const end of [999999999999, 10 ** 13, Number.MAX_SAFE_INTEGER]) {
      const body = {
        zugang: ticketText(),
        bis: '2027-02-13',
        zertifikat: certText({ key: FAKE_KEY, role: 'lb:art', end }),
        mandant: '1',
        rolle: 'lb:art',
      };
      expect(readUpgradeAnswer(J(body), 'alpha', DEV, FAKE_KEY)).toBeUndefined();
    }
  });
});

describe('audit 50: sanity of the fixture', () => {
  it('the same answer with an ordinary end is read', () => {
    const body = {
      zugang: ticketText(),
      bis: '2027-02-13',
      zertifikat: certText({ key: FAKE_KEY, role: 'lb:art' }),
      mandant: '1',
      rolle: 'lb:art',
    };
    expect(readUpgradeAnswer(J(body), 'alpha', DEV, FAKE_KEY)?.until).toBe('2027-02-13');
  });
});
