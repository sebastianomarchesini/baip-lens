/**
 * The answers a request to one of the two public sources of the dependency
 * lookup is repeated after: a 429 and every 5xx. The HTTP client on its own
 * repeats 429, 500, 502, 503 and 504 only, and both sources are served
 * through networks whose passing errors have other numbers (520 to 524 of a
 * content delivery network, for one). A lookup makes one request per package
 * or per advisory and its result is all or nothing, so one such answer among
 * thousands would otherwise void the whole lookup.
 *
 * Both clients only read, the batch query of OSV.dev included (a POST that
 * changes nothing on the other side), so a repeat is safe. How often a
 * request is repeated is the caller's to say (`MAX_RETRIES` in
 * `src/dependencyCheck.ts`).
 */
export const REPEATED_STATUS: readonly number[] = [
  429,
  ...Array.from({ length: 100 }, (_, index) => 500 + index),
];
