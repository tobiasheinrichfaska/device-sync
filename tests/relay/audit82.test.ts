import { describe, expect, it } from 'vitest';
import { readDevicesAnswer } from '../../src/relay/admission.ts';

describe('audit 82: devices answer bound', () => {
  it('refuses a hoechstens the text bound could not hold a full list for', () => {
    const text = JSON.stringify({ geraete: [], hoechstens: 501 });
    expect(readDevicesAnswer(text)).toBeUndefined();
    expect(readDevicesAnswer(JSON.stringify({ geraete: [], hoechstens: 500 }))).toBeDefined();
  });
});
