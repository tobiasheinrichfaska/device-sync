// Short messages as audio tones. A byte is three tones: a start tone, the high nibble, and the low nibble
// shifted so a tone never repeats the one before it; each tone has soft edges against clicks. Detection
// measures the Goertzel power of every tone frequency in a Hann-windowed analysis frame. A message is
// `length | payload | check` (the check is 16 bits of a CRC-32 over the app's domain marker, length and
// payload), sent `plan.repeats` times. Pure: samples in and out (Float32Array), the sample rate and the
// plan are parameters, the plans are data so the band can change without touching the code.
import { isFloat32Array, isUint8Array } from '../core/bytes.ts';
import { BROWSER_LIMITS } from '../browser/limits.ts';
import { crc32, domainBytes } from './check.ts';
import { TRANSFER_LIMITS as L, fail, pass, type TransferResult } from './limits.ts';

export interface TonePlan {
  readonly id: 'ultrasonic' | 'audible';
  readonly baseHz: number;
  readonly stepHz: number;
  readonly toneMs: number;
  /** Silence between repetitions of the whole message. */
  readonly gapMs: number;
  readonly fadeMs: number;
  readonly repeats: number;
  readonly amplitude: number;
  /** Best tone power divided by the median of the others must reach this. */
  readonly minSnr: number;
  /** Absolute floor against silence. */
  readonly minPower: number;
}

/** 0-15 high nibble, 0-16 shifted low nibble, 17 start. */
export const TONE_COUNT = 18;
export const START_TONE = 17;

export const TONE_PLANS: readonly TonePlan[] = [
  {
    id: 'ultrasonic',
    baseHz: 17_500,
    stepHz: 110,
    toneMs: 90,
    gapMs: 150,
    fadeMs: 8,
    repeats: 2,
    amplitude: 0.5,
    minSnr: 8,
    minPower: 1e-10,
  },
  {
    id: 'audible',
    baseHz: 1_500,
    stepHz: 110,
    toneMs: 90,
    gapMs: 150,
    fadeMs: 8,
    repeats: 2,
    amplitude: 0.3,
    minSnr: 8,
    minPower: 1e-10,
  },
];

export function planById(id: string): TonePlan | undefined {
  return TONE_PLANS.find((p) => p.id === id);
}

export type ToneReason =
  'bad-app-id' | 'bad-payload' | 'bad-byte' | 'bad-rate' | 'bad-samples' | 'not-found';

export function toneHz(plan: TonePlan, tone: number): number {
  return plan.baseHz + tone * plan.stepHz;
}

/** Most repeats of a plan; far above any realistic value (the shipped plans use 2). */
const TONE_REPEATS_MAX = 1000;

/** The rate must be an integer in 8000..192000 Hz and the top tone below 0.45 of it (room for the filter). */
export function rateFits(plan: TonePlan, sampleRate: unknown): sampleRate is number {
  // a plan that is not an object (a hostile or missing argument) fits no rate: `bad-rate`, which also covers an unusable plan, never a throw
  if (typeof plan !== 'object' || plan === null) return false;
  const positive = (v: unknown, integer: boolean): boolean =>
    typeof v === 'number' && Number.isFinite(v) && v > 0 && (!integer || Number.isInteger(v));
  const notNegative = (v: unknown): boolean =>
    typeof v === 'number' && Number.isFinite(v) && v >= 0;
  // every number of the plan must be usable: a zero or negative length or repeat count would reach
  // `render`. A gap or a fade of 0 is valid (no gap; `render` keeps one sample of fade). The cap on
  // `repeats` only bounds the work of the render loop; the encoder's own length check still applies.
  if (
    !positive(plan.repeats, true) ||
    plan.repeats > TONE_REPEATS_MAX ||
    !positive(plan.toneMs, false) ||
    !notNegative(plan.gapMs) ||
    !notNegative(plan.fadeMs) ||
    !positive(plan.stepHz, false) ||
    !positive(plan.baseHz, false) ||
    typeof plan.amplitude !== 'number' ||
    !Number.isFinite(plan.amplitude) ||
    plan.amplitude <= 0 ||
    plan.amplitude > 1 ||
    !notNegative(plan.minSnr) ||
    !notNegative(plan.minPower)
  )
    return false;
  return (
    Number.isInteger(sampleRate) &&
    (sampleRate as number) >= 8_000 &&
    (sampleRate as number) <= 192_000 &&
    toneHz(plan, TONE_COUNT - 1) < 0.45 * (sampleRate as number)
  );
}

export function byteTones(byte: number): [number, number, number] {
  const hi = (byte >> 4) & 0xf;
  const lo = byte & 0xf;
  return [START_TONE, hi, (hi + 1 + lo) % 17];
}

export function durationMs(plan: TonePlan, messageBytes = 1): number {
  const once = messageBytes * 3 * plan.toneMs;
  return plan.repeats * once + (plan.repeats - 1) * plan.gapMs;
}

/** Renders bytes as tones, the whole run `plan.repeats` times with a gap between. */
function render(
  bytes: readonly number[],
  plan: TonePlan,
  sampleRate: number,
): Float32Array<ArrayBuffer> {
  const toneLen = Math.round((plan.toneMs / 1000) * sampleRate);
  const gapLen = Math.round((plan.gapMs / 1000) * sampleRate);
  const fade = Math.max(1, Math.round((plan.fadeMs / 1000) * sampleRate));
  const once = bytes.length * 3 * toneLen;
  const out = new Float32Array(plan.repeats * once + (plan.repeats - 1) * gapLen);
  for (let r = 0; r < plan.repeats; r++) {
    const offset = r * (once + gapLen);
    bytes.forEach((byte, b) => {
      byteTones(byte).forEach((tone, k) => {
        const omega = (2 * Math.PI * toneHz(plan, tone)) / sampleRate;
        const start = offset + (b * 3 + k) * toneLen;
        for (let i = 0; i < toneLen; i++) {
          const envelope = Math.min(1, i / fade, (toneLen - 1 - i) / fade);
          out[start + i] = plan.amplitude * envelope * Math.sin(omega * i);
        }
      });
    });
  }
  return out;
}

/**
 * Checks the size of a render before it is allocated: a tone must have at least `2 * frameSizeFor(rate)`
 * samples (two analysis frames, about 43 ms: one full frame then lies inside a tone whatever the start; a shorter one may not be found again) and the total plus one second of lead-in must fit the
 * decoder's `samplesMax`, so what the encoder makes is never refused by the decoder (`bad-samples`).
 */
function renderSize(
  octets: number,
  plan: TonePlan,
  sampleRate: number,
): TransferResult<number, ToneReason> {
  const toneLen = Math.round((plan.toneMs / 1000) * sampleRate);
  if (toneLen < 2 * frameSizeFor(sampleRate)) return fail('bad-samples');
  const gapLen = Math.round((plan.gapMs / 1000) * sampleRate);
  const total = plan.repeats * octets * 3 * toneLen + (plan.repeats - 1) * gapLen;
  if (!Number.isFinite(total) || total + sampleRate > BROWSER_LIMITS.samplesMax)
    return fail('bad-samples');
  return pass(total);
}

/** One byte as tones (the acknowledgement of the earlier implementation). */
export function synthesizeByte(
  byte: number,
  plan: TonePlan,
  sampleRate: number,
): TransferResult<Float32Array<ArrayBuffer>, ToneReason> {
  if (!Number.isInteger(byte) || byte < 0 || byte > 255) return fail('bad-byte');
  if (!rateFits(plan, sampleRate)) return fail('bad-rate');
  const size = renderSize(1, plan, sampleRate);
  if (!size.ok) return size;
  return pass(render([byte], plan, sampleRate));
}

function checkOf(domain: Uint8Array, body: Uint8Array): [number, number] {
  const c = crc32([domain, body]) & 0xffff;
  return [c >> 8, c & 0xff];
}

/** `length | payload | check` as bytes. */
export function messageBytes(
  appId: string,
  payload: Uint8Array,
): TransferResult<Uint8Array, ToneReason> {
  const domain = domainBytes(appId, 'tone');
  if (!domain) return fail('bad-app-id');
  if (!isUint8Array(payload) || payload.length < 1 || payload.length > L.toneMessageMax)
    return fail('bad-payload');
  const body = new Uint8Array(1 + payload.length);
  body[0] = payload.length;
  body.set(payload, 1);
  const [a, b] = checkOf(domain, body);
  const out = new Uint8Array(body.length + L.toneCheckBytes);
  out.set(body);
  out[body.length] = a;
  out[body.length + 1] = b;
  return pass(out);
}

/** A short message (1 to `toneMessageMax` octets) as samples. */
export function encodeToneMessage(
  appId: string,
  payload: Uint8Array,
  plan: TonePlan,
  sampleRate: number,
): TransferResult<Float32Array<ArrayBuffer>, ToneReason> {
  const m = messageBytes(appId, payload);
  if (!m.ok) return m;
  if (!rateFits(plan, sampleRate)) return fail('bad-rate');
  const size = renderSize(m.value.length, plan, sampleRate);
  if (!size.ok) return size;
  return pass(render([...m.value], plan, sampleRate));
}

export function goertzelPower(samples: ArrayLike<number>, sampleRate: number, hz: number): number {
  const coeff = 2 * Math.cos((2 * Math.PI * hz) / sampleRate);
  let s1 = 0;
  let s2 = 0;
  for (let i = 0; i < samples.length; i++) {
    const s0 = (samples[i] ?? 0) + coeff * s1 - s2;
    s2 = s1;
    s1 = s0;
  }
  const n = Math.max(1, samples.length);
  return (s1 * s1 + s2 * s2 - coeff * s1 * s2) / (n * n);
}

/** Power of every tone frequency in one Hann-windowed frame. */
export function levels(samples: ArrayLike<number>, sampleRate: number, plan: TonePlan): number[] {
  const n = samples.length;
  const windowed = new Float32Array(n);
  for (let i = 0; i < n; i++)
    windowed[i] =
      (samples[i] ?? 0) * (0.5 - 0.5 * Math.cos((2 * Math.PI * i) / Math.max(1, n - 1)));
  return Array.from({ length: TONE_COUNT }, (_, tone) =>
    goertzelPower(windowed, sampleRate, toneHz(plan, tone)),
  );
}

/** The tone clearly present in this frame, or null. */
export function classify(
  samples: ArrayLike<number>,
  sampleRate: number,
  plan: TonePlan,
): number | null {
  const power = levels(samples, sampleRate, plan);
  let best = 0;
  power.forEach((p, i) => {
    if (p > (power[best] ?? 0)) best = i;
  });
  const top = power[best] ?? 0;
  const others = power.filter((_, i) => i !== best).sort((a, b) => a - b);
  const median = others[Math.floor(others.length / 2)] ?? 0;
  if (!(top >= plan.minPower) || top < plan.minSnr * median) return null;
  return best;
}

/** Analysis frame length: about 21 ms whatever the rate, so the bins stay narrower than a tone step. */
export const frameSizeFor = (sampleRate: number): number => Math.round(sampleRate / 46.875);

/** Symbols of consecutive analysis frames. */
export function analyze(
  samples: Float32Array,
  sampleRate: number,
  plan: TonePlan,
  frameSize = frameSizeFor(sampleRate),
  hop = Math.max(1, frameSize >> 1),
): (number | null)[] {
  const symbols: (number | null)[] = [];
  // a frame under 2 samples or a hop under 1 never advances or classifies nothing
  if (!Number.isInteger(frameSize) || frameSize < 2 || !Number.isInteger(hop) || hop < 1)
    return symbols;
  for (let start = 0; start + frameSize <= samples.length; start += hop)
    symbols.push(classify(samples.subarray(start, start + frameSize), sampleRate, plan));
  return symbols;
}

/** Bytes found in a symbol stream; a tone counts once it held for `minRun` frames. */
export function decodeTones(symbols: readonly (number | null)[], minRun = 2): number[] {
  const tokens: number[] = [];
  let current: number | null = null;
  let run = 0;
  const flush = (): void => {
    // Adjacent tones never repeat by construction, so a tone split by a dip counts once.
    if (current !== null && run >= minRun && tokens[tokens.length - 1] !== current)
      tokens.push(current);
  };
  for (const symbol of symbols) {
    if (symbol === current) {
      run++;
      continue;
    }
    flush();
    current = symbol;
    run = 1;
  }
  flush();
  const bytes: number[] = [];
  for (let i = 0; i + 2 < tokens.length; i++) {
    if (tokens[i] !== START_TONE) continue;
    const hi = tokens[i + 1] ?? -1;
    const shifted = tokens[i + 2] ?? -1;
    if (hi < 0 || hi > 15 || shifted < 0 || shifted > 16) continue;
    const lo = (shifted - hi - 1 + 34) % 17;
    if (lo > 15) continue;
    bytes.push(hi * 16 + lo);
    i += 2;
  }
  return bytes;
}

/** The first message in a byte stream whose length and check hold, or undefined. */
export function findMessage(appId: string, bytes: readonly number[]): Uint8Array | undefined {
  const domain = domainBytes(appId, 'tone');
  if (!domain) return undefined;
  for (let i = 0; i < bytes.length; i++) {
    const len = bytes[i] as number;
    if (len < 1 || len > L.toneMessageMax || i + 1 + len + L.toneCheckBytes > bytes.length)
      continue;
    const body = Uint8Array.from(bytes.slice(i, i + 1 + len));
    const [a, b] = checkOf(domain, body);
    if (bytes[i + 1 + len] === a && bytes[i + 2 + len] === b) return body.slice(1);
  }
  return undefined;
}

function samplesOk(samples: unknown): samples is Float32Array {
  if (!isFloat32Array(samples)) return false;
  if (samples.length < 1 || samples.length > BROWSER_LIMITS.samplesMax) return false;
  for (let i = 0; i < samples.length; i++) if (!Number.isFinite(samples[i])) return false;
  return true;
}

/** Decodes a recording that holds one message. Offset, clipping and noise are tolerated by the detector. */
export function decodeToneMessage(
  appId: string,
  samples: Float32Array,
  plan: TonePlan,
  sampleRate: number,
): TransferResult<Uint8Array, ToneReason> {
  if (!domainBytes(appId, 'tone')) return fail('bad-app-id');
  if (!rateFits(plan, sampleRate)) return fail('bad-rate');
  if (!samplesOk(samples)) return fail('bad-samples');
  const found = findMessage(appId, decodeTones(analyze(samples, sampleRate, plan)));
  return found ? pass(found) : fail('not-found');
}

export interface ToneListener {
  /** Feeds the next buffer of the microphone; returns the first message once its check holds. */
  push(samples: Float32Array): TransferResult<Uint8Array, ToneReason>;
  reset(): void;
}

/**
 * Streaming decoder for `AudioSource`: keeps the unanalysed tail, classifies each finished frame once and
 * looks for a message in the bounded symbol list. After a message was found the symbols are dropped (a
 * repeat of the same message would be found again: the app stops listening).
 */
export function createToneListener(
  appId: string,
  plan: TonePlan,
  sampleRate: number,
): TransferResult<ToneListener, ToneReason> {
  if (!domainBytes(appId, 'tone')) return fail('bad-app-id');
  if (!rateFits(plan, sampleRate)) return fail('bad-rate');
  const size = frameSizeFor(sampleRate);
  const hop = size >> 1;
  let tail = new Float32Array(0);
  let symbols: (number | null)[] = [];
  return pass({
    reset() {
      tail = new Float32Array(0);
      symbols = [];
    },
    push(samples) {
      if (!samplesOk(samples)) return fail('bad-samples');
      const buf = new Float32Array(tail.length + samples.length);
      buf.set(tail);
      buf.set(samples, tail.length);
      let at = 0;
      let added = false;
      while (at + size <= buf.length) {
        symbols.push(classify(buf.subarray(at, at + size), sampleRate, plan));
        added = true;
        at += hop;
      }
      tail = buf.slice(at);
      if (symbols.length > L.toneSymbolsMax) symbols = symbols.slice(-L.toneSymbolsMax);
      if (!added) return fail('not-found');
      const found = findMessage(appId, decodeTones(symbols));
      if (!found) return fail('not-found');
      symbols = [];
      return pass(found);
    },
  });
}
