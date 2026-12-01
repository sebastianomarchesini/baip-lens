import type { PackageScope, RawLockedPackage } from '../../model/raw.js';

/*
 * What the rules about looked-up packages share (`DEP_KNOWN_CVE`,
 * `DEP_DEPRECATED`): how a package version of a project is named, how two
 * records of one version are read as one, and which lockfile a finding may
 * point at. Each rule looks a package up in the table of its own source
 * with the same key, so a package version means the same in both.
 */

/** A finding names this many lockfiles of a package, with the true number next to them. */
export const MAX_LOCKFILES = 5;

const SCOPE_ORDER: Record<PackageScope, number> = { prod: 0, optional: 1, dev: 2 };

/** Code-point order, so the result does not depend on the process locale. */
export function compareText(a: string, b: string): number {
  if (a === b) return 0;
  return a < b ? -1 : 1;
}

/** A name holds no `@` after its first character and a version none at all, so the key is unambiguous. */
export function packageKey(name: string, version: string): string {
  return `${name}@${version}`;
}

/** A package of a project, with what a second record of the same version adds. */
export interface LockedPackage {
  name: string;
  version: string;
  direct: boolean;
  scope: PackageScope;
  lockfiles: Set<string>;
}

/**
 * The packages of a project, each version once. The lockfile step writes
 * one record per version; should a snapshot hold two, they are merged as
 * that step merges two lockfile entries: direct when one is, and the scope
 * that installs it most widely.
 */
export function lockedPackages(packages: readonly RawLockedPackage[]): Map<string, LockedPackage> {
  const merged = new Map<string, LockedPackage>();
  for (const { name, version, direct, scope, lockfiles } of packages) {
    const key = packageKey(name, version);
    const known = merged.get(key);
    if (known === undefined) {
      merged.set(key, { name, version, direct, scope, lockfiles: new Set(lockfiles) });
      continue;
    }
    known.direct ||= direct;
    if (SCOPE_ORDER[scope] < SCOPE_ORDER[known.scope]) known.scope = scope;
    for (const file of lockfiles) known.lockfiles.add(file);
  }
  return merged;
}

/** A path with a `node_modules` folder in it: the lockfile npm wrote into the installed tree. */
export function isInsideNodeModules(file: string): boolean {
  return file.split('/').includes('node_modules');
}
