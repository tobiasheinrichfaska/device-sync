// audit 82: buildVapid never signs a header that checkVapid / the relay would refuse as too long.
import { describe, expect, it } from 'vitest';
import { buildVapid, checkVapid, generateVapidKeys } from '../../src/push/index.ts';
import { PUSH_LIMITS } from '../../src/push/limits.ts';

const NOW = 1_800_000_000;
const hostOfLength = (n: number): string => {
  const labels: string[] = [];
  let len = 0;
  while (len < n) {
    const l = Math.min(60, Math.max(1, n - len - 1));
    labels.push('a'.repeat(l));
    len += l + 1;
  }
  return `${labels.join('.')}.example`;
};

describe('audit 82: buildVapid and the header limit', () => {
  it('a long host is refused as audience, and every header it does build passes checkVapid', async () => {
    const keys = await generateVapidKeys();
    let refused = 0;
    for (const n of [100, 300, 500, 540, 560, 580, 600, 700]) {
      const endpoint = `https://${hostOfLength(n)}/p/x`;
      const built = await buildVapid({ endpoint, ...keys, nowS: NOW });
      if (built.ok) {
        expect(built.value.header.length).toBeLessThanOrEqual(PUSH_LIMITS.ringVapidMax);
        const checked = await checkVapid({ header: built.value.header, endpoint, nowS: NOW });
        expect(checked.ok).toBe(true);
      } else {
        refused += 1;
        expect(built.reason).toBe('audience');
      }
    }
    expect(refused).toBeGreaterThan(0);
  });

  it('a subject that makes the header too long is named as subject', async () => {
    const keys = await generateVapidKeys();
    const subject = `https://${'s'.repeat(180)}.example`;
    let named = false;
    for (let n = 300; n <= 600 && !named; n += 4) {
      const endpoint = `https://${hostOfLength(n)}/p/x`;
      const bare = await buildVapid({ endpoint, ...keys, nowS: NOW });
      const withSub = await buildVapid({ endpoint, ...keys, nowS: NOW, subject });
      if (bare.ok && !withSub.ok) {
        expect(withSub.reason).toBe('subject');
        named = true;
      }
      if (!bare.ok) expect(!withSub.ok && withSub.reason).toBe('audience');
    }
    expect(named).toBe(true);
  });
});
