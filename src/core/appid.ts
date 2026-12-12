/**
 * Internal (not exported from the package): whether `appId` is one the markers accept
 * (`^[a-z][a-z0-9]{1,15}$`). Drivers, readers and predicates ask this first and answer a code or
 * `false`; writers let `marker` throw, because an invalid app id there is a programming error.
 */
export const isAppId = (appId: unknown): appId is string =>
  typeof appId === 'string' && /^[a-z][a-z0-9]{1,15}$/.test(appId);
