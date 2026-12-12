// audit 62: maxGrantChars covers a grant full of escapes in the four ids outside the audience.
import { describe, expect, it } from 'vitest';
import { GROUP_LIMITS, parseGrant } from '../../src/group/index.ts';
import { maxGrantChars, resolveGroupLimits } from '../../src/group/limits.ts';
import { grantText } from '../../src/group/wire.ts';
import { APP } from './helpers.ts';

const id = (c: string, tag: string): string => (tag + c.repeat(200)).slice(0, 200);
const b64 = (n: number): string => 'A'.repeat(n);

describe('audit 62: worst-case grant size', () => {
  for (const maxAudience of [GROUP_LIMITS.maxAudience, 2]) {
    it(`a grant of escape-heavy 200-character ids is read back (maxAudience ${maxAudience})`, () => {
      const lim = { maxAudience };
      const audience = Array.from({ length: maxAudience }, (_, i) =>
        (String(100 + i) + '\\'.repeat(200)).slice(0, 200),
      ).sort();
      const author = audience[0]!;
      const text = grantText(APP, {
        set: id('"', 's'),
        epoch: 1,
        author,
        from: id('\\', 'f'),
        to: id('"', 't'),
        kid: b64(22),
        key: b64(43),
        audience,
        sig: b64(86),
      });
      expect(text.length).toBeLessThanOrEqual(maxGrantChars(resolveGroupLimits(lim)));
      expect(parseGrant(APP, text, lim)).toBeDefined();
    });
  }
});
