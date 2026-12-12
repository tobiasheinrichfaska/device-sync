// Audit 91 (push): a ring request the client would refuse for its body size, and a worker URL with port 0.
import { describe, expect, it } from 'vitest';
import { buildServiceWorkerSource, isRingRequest } from '../../src/push/index.ts';

const VAPID = `vapid t=${'a'.repeat(300)}.${'b'.repeat(300)}.${'c'.repeat(250)}, k=${'k'.repeat(87)}`;

describe('audit 91', () => {
  it('isRingRequest refuses a request whose JSON body is over the relay body limit', () => {
    const request = {
      endpoint: 'https://fcm.googleapis.com/' + '"'.repeat(870),
      vapid: VAPID,
      ttl: 60,
      urgency: 'normal',
      content: new Uint8Array(4096),
    };
    expect(isRingRequest(request)).toBe(false);
    expect(isRingRequest({ ...request, endpoint: 'https://fcm.googleapis.com/send/x' })).toBe(true);
  });

  it('the worker refuses a URL with port 0', () => {
    const base = { texts: { en: { title: 'News', body: 'New.' } }, fallback: 'en', tag: 'news' };
    expect(buildServiceWorkerSource({ ...base, appUrl: 'https://a.b:8080/' }).ok).toBe(true);
    expect(buildServiceWorkerSource({ ...base, appUrl: 'https://a.b:0/' }).ok).toBe(false);
  });
});
