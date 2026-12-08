// The conformance runner against the reference server (it must pass), without the test interface
// (cases that need it are skipped, never passed), and against deliberately broken variants of the
// server (it must fail).
import { describe, expect, it } from 'vitest';
import { runConformance } from '../../src/relay/conformance.ts';
import { BASE, CASES, CASES_R2, serverFor } from './helpers.ts';
import { RELAY_LIMITS, type RelayLimits } from '../../src/relay/limits.ts';
import type { Defect } from './reference-server.ts';

const failures = (r: Awaited<ReturnType<typeof runConformance>>): string[] =>
  r.results.filter((x) => x.status === 'fail').map((x) => `${x.name}: ${x.reasons.join(' | ')}`);

describe('conformance runner against the reference server', () => {
  it('passes every case with the test interface', async () => {
    const server = serverFor();
    const report = await runConformance(BASE, server.fetch, {
      cases: CASES,
      control: server.control,
    });
    expect(failures(report)).toEqual([]);
    expect(report.skipped).toBe(0);
    expect(report.passed).toBe(CASES.cases.length);
  });

  it('without the test interface the cases that need it are skipped, the rest pass', async () => {
    const server = serverFor();
    const report = await runConformance(BASE, server.fetch, { cases: CASES });
    expect(failures(report)).toEqual([]);
    const needing = CASES.cases.filter((c) => (c.needs ?? []).length > 0);
    expect(needing.length).toBeGreaterThan(5);
    expect(report.skipped).toBe(needing.length);
    expect(report.passed).toBe(CASES.cases.length - needing.length);
    for (const r of report.results.filter((x) => x.status === 'skip')) {
      expect(r.reasons[0]).toContain('test interface');
    }
  });

  it('a clock offset between runner and server does not matter when the runner is told the server time', async () => {
    const server = serverFor({ now: () => Date.now() + 3_600_000 });
    const report = await runConformance(BASE, server.fetch, {
      cases: CASES,
      control: server.control,
      now: server.now,
    });
    expect(failures(report)).toEqual([]);
  });

  it('every case has a name, steps, and every request step an expectation; names are unique', () => {
    const names = new Set<string>();
    for (const c of CASES.cases) {
      expect(names.has(c.name), c.name).toBe(false);
      names.add(c.name);
      expect(c.steps.length, c.name).toBeGreaterThan(0);
      for (const s of c.steps) if (s.request) expect(s.expect, c.name).toBeDefined();
    }
  });

  it('the kinds that no case can provoke are in no case (the document says so)', () => {
    const text = JSON.stringify([...CASES.cases, ...CASES_R2.cases]);
    for (const k of ['zu-langsam', 'beschaeftigt', 'intern', 'geraet-unbekannt']) {
      expect(text, k).not.toContain(`"art":"${k}"`);
    }
    expect(text).not.toContain('"art":"entwickler-nicht-eingerichtet"');
  });

  it('the cases cover every endpoint and every error kind a client can provoke over HTTP', () => {
    const text = JSON.stringify(CASES.cases);
    for (const path of [
      '/gesund',
      '/v1/einschreiben',
      '/v1/ping',
      '/v1/erneuern',
      '/v1/einladen',
      '/v1/ablegen',
      '/v1/abholen',
      '/v1/klingeln',
    ]) {
      expect(text, path).toContain(`"${path}`);
    }
    // Kinds that need a clock, a long wait, or a fault in the server cannot be provoked.
    const unreachable = new Set(['zu-langsam', 'beschaeftigt', 'intern', 'neue-fassung-noetig']);
    const kinds = [...text.matchAll(/"art":"([a-z-]+)"/g)].map((m) => m[1]);
    for (const k of [
      'unbekannt',
      'methode',
      'herkunft',
      'typ',
      'zu-gross',
      'unlesbar',
      'zugang-fehlt',
      'zugang-ungueltig',
      'zugang-abgelaufen',
      'app-unbekannt',
      'gesperrt',
      'zu-viele-anfragen',
      'nachweis-ungueltig',
      'nachweis-nicht-eingerichtet',
      'nachweis-unterschrift',
      'nachweis-abgelaufen',
      'einladung-ungueltig',
      'einladung-abgelaufen',
      'einladen-aus',
      'verbraucht',
      'zu-viele-einschreibungen',
      'zu-viele-einladungen',
      'klingeln-ungueltig',
      'klingeln-zu-oft',
      'push-dienst',
      'geraete-voll',
      'aufnahme-geschlossen',
      'relay-voll',
      'voll',
      'app-voll',
      'absender-voll',
      'empfaenger-voll',
    ]) {
      expect(unreachable.has(k), k).toBe(false);
      expect(kinds, k).toContain(k);
    }
  });
});

describe('conformance runner against broken servers', () => {
  const defects: readonly Defect[] = [
    'origin-status',
    'no-nosniff',
    'no-vary',
    'cache-allowed',
    'expired-as-invalid',
    'keep-after-collect',
    'cors-for-all',
    'unknown-member-ok',
    'self-drop-ok',
    'reuse-wrong-kind',
    'drop-no-order',
    'preflight-for-all',
    'preflight-weak',
    'type-any-application',
    'no-charset',
    'set-cookie',
    'global-request-limit',
    'no-total-limit',
    'collect-limit-plus-one',
    'ring-host-loose',
  ];
  for (const defect of defects) {
    it(`fails on the defect "${defect}"`, async () => {
      const server = serverFor({ defect });
      const report = await runConformance(BASE, server.fetch, {
        cases: CASES,
        control: server.control,
      });
      expect(report.failed, defect).toBeGreaterThan(0);
    });
  }

  // A number that is one off, in either direction, of what the document says.
  const wrongLimits: readonly Partial<RelayLimits>[] = [
    { maxBodyBytes: RELAY_LIMITS.maxBodyBytes + 1 },
    { maxBodyBytes: RELAY_LIMITS.maxBodyBytes - 1 },
    { maxBodyRing: RELAY_LIMITS.maxBodyRing + 1 },
    { maxBodyRing: RELAY_LIMITS.maxBodyRing - 1 },
    { maxBodyDrop: RELAY_LIMITS.maxBodyDrop + 1 },
    { maxBodyDrop: RELAY_LIMITS.maxBodyDrop - 1 },
    { waitMs: 31_000 },
    { waitMs: 29_000 },
    { presenceMs: 31_000 },
    { presenceMs: 29_000 },
    { requestsPerMinute: RELAY_LIMITS.requestsPerMinute + 1 },
    { requestsPerMinute: RELAY_LIMITS.requestsPerMinute - 1 },
    { proofMaxSeconds: RELAY_LIMITS.proofMaxSeconds + 1 },
    { proofMaxSeconds: RELAY_LIMITS.proofMaxSeconds - 1 },
    { proofSkewSeconds: RELAY_LIMITS.proofSkewSeconds + 1 },
    { proofSkewSeconds: RELAY_LIMITS.proofSkewSeconds - 1 },
    { ringEndpointMax: RELAY_LIMITS.ringEndpointMax + 1 },
    { ringEndpointMax: RELAY_LIMITS.ringEndpointMax - 1 },
    { ringVapidMax: RELAY_LIMITS.ringVapidMax + 1 },
    { ringVapidMax: RELAY_LIMITS.ringVapidMax - 1 },
    { ringContentMax: RELAY_LIMITS.ringContentMax + 1 },
    { ringContentMax: RELAY_LIMITS.ringContentMax - 1 },
  ];
  for (const limits of wrongLimits) {
    it(`fails on a server with ${JSON.stringify(limits)}`, async () => {
      const server = serverFor({ limits });
      const report = await runConformance(BASE, server.fetch, {
        cases: CASES,
        control: server.control,
      });
      expect(report.failed, JSON.stringify(limits)).toBeGreaterThan(0);
    });
  }

  it('a server that is not there fails every case it runs, with a reason, and never throws', async () => {
    const report = await runConformance(BASE, () => Promise.reject(new Error('down')), {
      cases: CASES,
      only: (n) => n.startsWith('ping with'),
    });
    expect(report.failed).toBe(1);
    expect(report.results[0]?.reasons[0]).toContain('no answer');
  });
});

describe('the version-1 cases against a server of revision 2', () => {
  it('a relay with the admission revision still answers every version-1 case as version 1 says', async () => {
    const server = serverFor({ revision: 2 });
    const report = await runConformance(BASE, server.fetch, {
      cases: CASES,
      control: server.control,
    });
    expect(failures(report)).toEqual([]);
    expect(report.passed).toBe(CASES.cases.length);
  });

  it('a relay of revision 2 that does not check devicesTotal fails the version-1 case too', async () => {
    const server = serverFor({ revision: 2, defect: 'no-total-limit' });
    const report = await runConformance(BASE, server.fetch, {
      cases: CASES,
      control: server.control,
    });
    expect(report.results.filter((x) => x.status === 'fail').map((x) => x.name)).toEqual([
      'a relay that already knows its maximum number of devices takes no new one',
    ]);
  });
});

describe('conformance runner is strict about what a broken relay may answer', () => {
  const HEADERS = {
    'content-type': 'application/json',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    vary: 'Origin',
  };
  const one = (body: unknown) => ({
    format: 'relay-conformance/1' as const,
    fixture: CASES.fixture,
    cases: [
      {
        name: 'strict body',
        steps: [
          {
            name: 'health',
            request: { method: 'GET', path: '/gesund' },
            expect: { status: 200, body },
          },
        ],
      },
    ],
  });
  const answer = (text: string): typeof fetch =>
    (async () => new Response(text, { status: 200, headers: HEADERS })) as unknown as typeof fetch;

  it('an empty body does not pass a case that expects a body', async () => {
    const r = await runConformance(BASE, answer(''), { cases: one({ ok: true }) });
    expect(r.results[0]?.status).toBe('fail');
    expect(r.results[0]?.reasons.join(' ')).toContain('body is empty');
  });

  it('an extra member named like an Object.prototype member is flagged', async () => {
    const r = await runConformance(BASE, answer('{"ok":true,"constructor":1}'), {
      cases: one({ ok: true }),
    });
    expect(r.results[0]?.reasons.join(' ')).toContain('constructor: member not in the protocol');
    const ok = await runConformance(BASE, answer('{"ok":true}'), { cases: one({ ok: true }) });
    expect(ok.results[0]?.reasons.filter((x) => x.includes('body'))).toEqual([]);
  });
});

describe('conformance runner: lengths and boundaries', () => {
  it('a string longer than maxLength in an expected body fails', async () => {
    const cases = {
      format: 'relay-conformance/1' as const,
      fixture: CASES.fixture,
      cases: [
        {
          name: 'maxlen',
          steps: [
            {
              name: 'health',
              request: { method: 'GET', path: '/gesund' },
              expect: { status: 200, body: { fehler: { $type: 'string', maxLength: 5 } } },
            },
          ],
        },
      ],
    };
    const fetchLong = (async () =>
      new Response('{"fehler":"abcdefgh"}', {
        status: 200,
        headers: { 'content-type': 'application/json' },
      })) as unknown as typeof fetch;
    const r = await runConformance(BASE, fetchLong, { cases });
    expect(r.results[0]?.reasons.join(' ')).toContain('over 5');
  });

  it('the exact-limit "is read" step does not accept a closed connection', () => {
    const steps = CASES.cases.flatMap((c) => c.steps);
    const exact = steps.filter((s) =>
      JSON.stringify(s.request?.body ?? '').includes('"count":6291448'),
    );
    expect(exact.length).toBe(1);
    expect(exact[0]?.expect?.mayCloseConnection).toBeUndefined();
  });
});
