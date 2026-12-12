// audit 69: a conforming drop answer with 50 refusals full of escapes is read, not `malformed`.
import { describe, expect, it } from 'vitest';
import { readDropAnswer, dropAnswerChars } from '../../src/relay/index.ts';

describe('relay audit 69', () => {
  it('reads the worst-case drop answer (50 refusals, 200-character fehler as 6-character escapes)', () => {
    const asked = Array.from({ length: 50 }, (_, i) =>
      `dev${String(i).padStart(2, '0')}`.padEnd(40, 'x'),
    );
    const fehler = '\\u00e4'.repeat(200);
    const text =
      '{"ergebnisse":[' +
      asked
        .map((g) => `{"geraet":"${g}","ok":false,"art":"${'a'.repeat(40)}","fehler":"${fehler}"}`)
        .join(',') +
      ']}';
    expect(text.length).toBeGreaterThan(60_000);
    expect(text.length).toBeLessThanOrEqual(dropAnswerChars(asked));
    const r = readDropAnswer(text, asked);
    expect(r?.length).toBe(50);
  });
});
