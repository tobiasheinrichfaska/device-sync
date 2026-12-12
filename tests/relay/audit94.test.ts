// Audit 94 (relay): a named random placeholder used twice inside an array is one token (docs: "Placeholders").
import { describe, expect, it } from 'vitest';
import { runConformance } from '../../src/relay/conformance.ts';
import { BASE, CASES, serverFor } from './helpers.ts';

describe('audit 94', () => {
  it('two uses of one named token in an array are the same token', async () => {
    const server = serverFor();
    const bodies: string[] = [];
    const recording: typeof server.fetch = (input, init) => {
      if (typeof init?.body === 'string') bodies.push(init.body);
      return server.fetch(input, init);
    };
    const cases = {
      ...CASES,
      cases: [
        {
          name: 'array tokens',
          spec: 'Placeholders',
          steps: [
            {
              name: 'two uses',
              request: {
                method: 'POST',
                path: '/v1/einschreiben',
                headers: { Origin: 'https://alpha.example', 'Content-Type': 'application/json' },
                body: {
                  json: {
                    a: ['{{invitation:alpha:+300:main:N}}', '{{invitation:alpha:+300:main:N}}'],
                  },
                },
              },
              expect: { status: 400 },
            },
          ],
        },
      ],
    };
    await runConformance(BASE, recording, { cases: cases as never });
    const sent = JSON.parse(bodies[0] ?? '{}') as { a: string[] };
    expect(sent.a).toHaveLength(2);
    expect(sent.a[0]).toBe(sent.a[1]);
    expect(typeof sent.a[0]).toBe('string');
    expect((sent.a[0] ?? '').includes('{{')).toBe(false);
  });
});
