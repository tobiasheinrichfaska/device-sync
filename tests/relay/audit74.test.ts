// Audit round 74: a case member named `__proto__` survives the placeholder expansion.
import { describe, expect, it } from 'vitest';
import { runConformance, type ConformanceCases } from '../../src/relay/conformance.ts';
import { BASE, CASES } from './helpers.ts';

describe('audit 74: conformance runner', () => {
  it('sends a body member named __proto__', async () => {
    const bodies: unknown[] = [];
    const cases: ConformanceCases = {
      format: 'relay-conformance/1',
      fixture: CASES.fixture,
      cases: [
        {
          name: 'proto member',
          steps: [
            {
              request: {
                method: 'POST',
                path: '/v1/ping',
                body: { json: JSON.parse('{"a":1,"__proto__":{"x":1}}') as unknown },
              },
              expect: { status: 200, body: JSON.parse('{"a":1,"__proto__":{"x":1}}') as unknown },
            },
          ],
        },
      ],
    };
    const fetchFn = (_url: unknown, init?: { body?: unknown }) => {
      bodies.push(init?.body);
      return Promise.resolve(
        new Response('{"a":1}', {
          status: 200,
          headers: { 'content-type': 'application/json; charset=utf-8' },
        }),
      );
    };
    const report = await runConformance(BASE, fetchFn as never, { cases });
    expect(bodies[0]).toBe('{"a":1,"__proto__":{"x":1}}');
    // the expectation keeps the member too: the answer lacks it
    expect(report.results[0]?.reasons.join('\n')).toContain('__proto__');
  });
});
