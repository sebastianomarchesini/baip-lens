import type { Finding } from '../../model/finding.js';
import { owaspUrl } from '../../model/owasp.js';
import type { RawDeprecation, RawProject } from '../../model/raw.js';
import { type MatrixSeverity, projectFinding } from '../project/support.js';
import { type Analyzer, type AnalyzerContext, ruleHelpUri } from '../types.js';
import {
  type LockedPackage,
  MAX_LOCKFILES,
  compareText,
  isInsideNodeModules,
  lockedPackages,
  packageKey,
} from './lockedPackages.js';

export const RULE_ID = 'DEP_DEPRECATED';

/*
 * A deprecated version is no weakness by itself: its maintainers say that it
 * should no longer be used, and it gets no fixes any more, so a flaw that is
 * found in it later stays. That pays off only together with such a flaw:
 * impact `minor` in both cases. What differs is how much stands between an
 * attacker and that flaw.
 *
 * A direct dependency whose latest version is deprecated as well was given
 * up as a whole: there is no version to move to, the package has to be
 * replaced, and until then code the app calls itself is maintained by
 * nobody. `minor` × `advanced` gives `medium`.
 */
const ABANDONED: MatrixSeverity = { impact: 'minor', easeOfAttack: 'advanced' };
/*
 * Everything else: a version with a newer one that is not deprecated (an
 * upgrade clears it), and a transitive package, which the app reaches only
 * through the dependency that brings it in. `minor` × `complex`, the pair
 * that gives `low` (`minor` × `advanced` is `medium`).
 */
const OUTDATED: MatrixSeverity = { impact: 'minor', easeOfAttack: 'complex' };

const TITLE = 'Deprecated dependency';

/** What has to be done about a deprecated version: move to another version, or to another package. */
type Branch = 'upgrade' | 'replace';

/*
 * The texts are short on purpose. Deprecated packages are common, a project
 * can have very many of them, and every finding repeats its text: 20,000 of
 * these findings must fit into a snapshot next to what `DEP_KNOWN_CVE` writes
 * for the same packages (test/unit/snapshotCapacity.test.ts). What a
 * deprecation means is said once, in the description of the rule; the rest
 * is in docs/rules.md.
 */
const REMEDIATIONS: Record<Branch, string> = {
  upgrade:
    'Move to a version that is not deprecated: the latest one is not, and `message` often ' +
    'names another. For a transitive package, upgrade the direct dependency that requires it: ' +
    '`npm ls <package>` shows it.',
  replace:
    'The package was given up as a whole: replace it (`message` often names a successor). For ' +
    'a transitive package, upgrade or replace the direct dependency that requires it: ' +
    '`npm ls <package>` shows it.',
};

const REFERENCES = ['https://docs.npmjs.com/cli/v11/commands/npm-deprecate', owaspUrl('A03:2025')];

/** What the registry says about one deprecated version, as far as a finding needs it. */
interface Deprecation {
  message: string;
  latest: string | null;
  latestDeprecated: boolean;
}

/** Everything of a row as one text: the last word between two rows about one version. */
function deprecationText({ message, latest }: Deprecation): string {
  return JSON.stringify([message, latest]);
}

/**
 * The table of the lookup, read once for all projects of the scan:
 * `name@version` of every deprecated package version to what the registry
 * says about it. The lookup writes one row per version; should a snapshot
 * hold two, one of them is read, the same whatever their order: the one that
 * says the package was given up, then the first by its text.
 */
function indexDeprecations(rows: readonly RawDeprecation[]): Map<string, Deprecation> {
  const found = new Map<string, Deprecation>();
  for (const { name, version, message, latest, latestDeprecated } of rows) {
    const key = packageKey(name, version);
    const row: Deprecation = { message, latest, latestDeprecated };
    const known = found.get(key);
    const order =
      known === undefined
        ? -1
        : Number(known.latestDeprecated) - Number(row.latestDeprecated) ||
          compareText(deprecationText(row), deprecationText(known));
    if (order < 0) found.set(key, row);
  }
  return found;
}

function findingFor(
  context: AnalyzerContext,
  project: RawProject,
  locked: LockedPackage,
  deprecation: Deprecation,
): Finding {
  const lockfiles = [...locked.lockfiles].sort(compareText);
  const [firstLockfile] = lockfiles;
  const { message, latest, latestDeprecated } = deprecation;
  return projectFinding(context, project, {
    id: RULE_ID,
    title: TITLE,
    subject: packageKey(locked.name, locked.version),
    severity: locked.direct && latestDeprecated ? ABANDONED : OUTDATED,
    evidence: {
      package: locked.name,
      version: locked.version,
      direct: locked.direct,
      scope: locked.scope,
      message,
      latest,
      latestDeprecated,
      lockfiles: lockfiles.slice(0, MAX_LOCKFILES),
      lockfileCount: lockfiles.length,
    },
    // A finding never points into `node_modules`: the lockfile of the installed tree is named in the evidence only.
    ...(firstLockfile === undefined || isInsideNodeModules(firstLockfile)
      ? {}
      : { location: { file: firstLockfile } }),
    remediation: REMEDIATIONS[latestDeprecated ? 'replace' : 'upgrade'],
    references: [...REFERENCES],
  });
}

function findingsFor(
  context: AnalyzerContext,
  project: RawProject,
  found: ReadonlyMap<string, Deprecation>,
): Finding[] {
  // null: a snapshot written before lockfiles were read says nothing about packages.
  if (project.dependencies === null) return [];
  const locked = [...lockedPackages(project.dependencies.packages)].sort(([a], [b]) =>
    compareText(a, b),
  );
  return locked.flatMap(([key, item]) => {
    const deprecation = found.get(key);
    return deprecation === undefined ? [] : [findingFor(context, project, item, deprecation)];
  });
}

/**
 * DEP_DEPRECATED: a package version that a lockfile of the project pins from
 * the public npm registry is marked as deprecated there. One finding per
 * project and package version; it reads the answers the lookup stored and
 * asks nothing itself. See docs/rules.md.
 */
export const deprecated: Analyzer = {
  rule: {
    id: RULE_ID,
    title: TITLE,
    description:
      'A package version that an npm lockfile of the project pins from the public npm registry is marked as deprecated there: its maintainers say that it should no longer be used, and it gets no more fixes, security fixes included. Medium for a direct dependency whose latest version is deprecated as well (the package was given up as a whole and has to be replaced), else low.',
    roles: [],
    owasp: ['A03:2025'],
    helpUri: ruleHelpUri(RULE_ID),
  },
  requires: ['collect.dependencies', 'collect.npm-deprecations'],
  analyze(context): Finding[] {
    const found = indexDeprecations(context.raw.deprecations);
    return context.raw.projects.flatMap((project) => findingsFor(context, project, found));
  },
};
