// audit 55: vapidAudience refuses hosts a URL parser reads as an IPv4 address and anything whose parsed origin differs.
import { describe, expect, it } from 'vitest';
import { vapidAudience } from '../../src/push/index.ts';

describe('vapidAudience: numeric last label', () => {
  it('refuses digits and 0x-hex last labels', () => {
    for (const e of [
      'https://4/x',
      'https://0xB/x',
      'https://push.example.4/x',
      'https://push.example.0x7f/x',
      'https://1.2.3.4/x',
      'https://push.example.4:8443/x',
    ])
      expect(vapidAudience(e), e).toBeUndefined();
  });
  it('still accepts ordinary hosts, also with digits inside labels', () => {
    expect(vapidAudience('https://push.example4.net/x')).toBe('https://push.example4.net');
    expect(vapidAudience('https://fcm.googleapis.com/fcm/send/abc')).toBe(
      'https://fcm.googleapis.com',
    );
  });
});
