/*
 * What the two lookups of the lockfile packages share (docs/data-sources.md
 * §12.3, §12.4): the list of packages they ask about, the pool that runs
 * their requests, and the bound on the waits a source may ask of them.
 * Nothing here makes a request itself.
 */

/**
 * How long one source may ask the lookup to wait, all the waits it asks for
 * added up: the pauses after a failed try, the time a `Retry-After` header
 * asks for, and the pacing when rate-limit headers show a low budget. With
 * one request per package, a source that throttles every request and then
 * answers it would otherwise hold a scan for hours, and nothing is written
 * before the lookup ends.
 *
 * It bounds the sum of the waits, not the time on a clock: the wait that
 * would pass it is refused and never made, and with several requests in
 * flight the sum is reached in far less time than it names.
 */
export const MAX_WAIT_MS = 10 * 60_000;

/**
 * Thrown in place of a wait that would take the waits of a source above
 * `MAX_WAIT_MS` (`src/dependencyCheck.ts`). It says nothing of what the
 * source sent: the reason a check is skipped with is `waitedTooLong`.
 */
export class LookupWaitError extends Error {
  override readonly name = 'LookupWaitError';

  constructor() {
    super('the lookup was asked to wait longer than it may');
  }
}

/**
 * Why the check of a source is skipped once it asked for more waiting than it
 * may: fixed words, and the name of the host. It says what the source asked
 * for, not what was waited: the wait that would pass the bound is not made.
 */
export function waitedTooLong(host: string): string {
  return `${host} asked the lookup to wait more than ${MAX_WAIT_MS / 60_000} minutes in all`;
}

/** A package version to look up: one the lockfile step kept, so one from the public npm registry. */
export interface PackageRef {
  name: string;
  version: string;
}

/** Order by code point, the same on every machine. */
export function compareText(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/** The distinct package versions, sorted by name and then version, in code point order. */
export function distinctPackages(packages: readonly PackageRef[]): PackageRef[] {
  const seen = new Set<string>();
  const distinct: PackageRef[] = [];
  for (const { name, version } of packages) {
    // A name holds no blank, so the key cannot stand for two packages.
    const key = `${name} ${version}`;
    if (seen.has(key)) continue;
    seen.add(key);
    distinct.push({ name, version });
  }
  return distinct.sort((a, b) => compareText(a.name, b.name) || compareText(a.version, b.version));
}

/** True once the lookup has failed: work that is under way starts no further request. */
export type Stopped = () => boolean;

export const NEVER_STOPPED: Stopped = () => false;

/**
 * Runs `work` on every item, at most `size` at a time. After the first
 * failure no further item is started; the ones in flight are waited for, and
 * the first failure is thrown. Work that makes more than one request asks
 * `stopped` before each further one.
 */
export async function inPool<T>(
  items: readonly T[],
  size: number,
  work: (item: T, stopped: Stopped) => Promise<void>,
): Promise<void> {
  let next = 0;
  let failed = false;
  let failure: unknown;
  const stopped: Stopped = () => failed;
  const worker = async (): Promise<void> => {
    while (!failed && next < items.length) {
      const item = items[next++] as T;
      try {
        await work(item, stopped);
      } catch (error) {
        if (!failed) failure = error;
        failed = true;
      }
    }
  };
  await Promise.all(Array.from({ length: Math.min(size, items.length) }, worker));
  if (failed) throw failure;
}
