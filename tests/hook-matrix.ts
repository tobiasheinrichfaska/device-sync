// The bad-answer matrix of the fail-closed hook tests: every entry must be read as a refusal.
export const boom = (): never => {
  throw new Error('boom');
};
export const rejected = (): Promise<never> => Promise.reject(new Error('late'));

/** Hooks that must all refuse, named for the failure message. */
export const REFUSING: readonly (readonly [string, () => unknown])[] = [
  ['sync false', () => false],
  ['undefined', () => undefined],
  ['truthy non-boolean', () => 1],
  ['string', () => 'yes'],
  ['throw', boom],
  ['async true', () => Promise.resolve(true)],
  ['async false', () => Promise.resolve(false)],
  ['rejected promise', rejected],
  [
    'thenable with rejecting then',
    () => ({ then: (_res: unknown, rej: (e: unknown) => void) => rej(new Error('x')) }),
  ],
  ['thenable whose then returns a rejected promise', () => ({ then: () => rejected() })],
  ['thenable whose then throws', () => ({ then: boom })],
  [
    'thenable with a throwing getter',
    () => ({
      get then(): never {
        throw new Error('get');
      },
    }),
  ],
  ['thenable true', () => ({ then: () => undefined })],
];

export async function unhandled(run: () => void | Promise<void>): Promise<unknown[]> {
  const seen: unknown[] = [];
  const on = (e: unknown): void => void seen.push(e);
  process.on('unhandledRejection', on);
  try {
    await run();
    await new Promise((r) => setTimeout(r, 25));
  } finally {
    process.off('unhandledRejection', on);
  }
  return seen;
}
