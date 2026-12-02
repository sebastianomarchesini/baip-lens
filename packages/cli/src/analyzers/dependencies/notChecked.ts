import type { Finding } from '../../model/finding.js';
import { owaspUrl } from '../../model/owasp.js';
import type { RawNotKept, RawProject, RawProjectDependencies } from '../../model/raw.js';
import type { Severity } from '../../model/severity.js';
import { projectFinding } from '../project/support.js';
import { type Analyzer, type AnalyzerContext, ruleHelpUri } from '../types.js';

export const RULE_ID = 'DEP_NOT_CHECKED';

/*
 * Not a weakness of the project: the report says how much of the lockfiles
 * was not looked at, so that "no finding" is never read as "checked". No
 * cell of the criticality matrix says that, so the severity is fixed.
 */
const SEVERITY: Severity = 'info';

/*
 * A linked local folder (a workspace member, a `file:` folder) is the
 * project's own code, not a package from somewhere else: there is nothing to
 * look up. It is counted in the evidence, but links alone raise no finding,
 * or every project with workspaces would carry one that nothing can clear.
 */
const OWN_CODE = 'link';

const SUBJECT = 'dependencies';

/** The reasons a package is not kept, in the order the evidence lists them. */
const REASONS = [
  'otherRegistry',
  'git',
  'file',
  'link',
  'bundled',
  'unknown',
  'excluded',
  'invalid',
] as const satisfies readonly (keyof RawNotKept)[];

/*
 * One fixed text for a folder and for a deployed app: the rule does not read
 * the deployment. The clause on `unknown` names both causes of an entry
 * without an address. The second one is a limit of this version: a
 * dependency that ships its own `npm-shrinkwrap.json` pins packages whose
 * lockfile entries carry no address, so they are counted here and not looked
 * up, although the dependency itself came from the public registry.
 */
const REMEDIATION =
  'A package is kept by name, and can be looked up for known vulnerabilities and deprecation, ' +
  'only when its lockfile entry was resolved from the public npm registry ' +
  '(`https://registry.npmjs.org`), so that no private package name is taken from a lockfile or ' +
  'sent anywhere. The evidence counts the others by reason, without their names. ' +
  '`otherRegistry`: resolved from a company registry or a mirror; check these with the audit ' +
  'that registry offers. `git` and `file`: taken from a repository, or from a local tarball or ' +
  'path; review them where their source lives. `link`: a local folder (a workspace member or ' +
  'a `file:` folder), which is code of the project itself and alone raises no finding. ' +
  '`bundled`: shipped inside another package, and fixed by upgrading that package. ' +
  '`unknown`: the lockfile entry has no `resolved` address. Either the lockfile was written ' +
  'without addresses (`omit-lockfile-registry-resolved`): recreate it with addresses to have ' +
  'these checked. Or a dependency ships its own `npm-shrinkwrap.json`, as several `@sap/*` ' +
  'packages do, and npm records the packages it pins without an address: upgrade that ' +
  'dependency; `npm audit` covers the packages it pins. `excluded`: held back on purpose with ' +
  '`--dependency-exclude`. `invalid`: a name or version that is not a plain npm one; look at ' +
  'the lockfile entry itself. `lockfilesNotRead`: lockfiles that were found but not read (more ' +
  'than 50 lockfiles or 64 MiB of them in one project, a lockfile that is not valid or too ' +
  'large, or more packages than one scan keeps); scan their folders on their own with ' +
  '`--path`. A deployed app is not read with `--path`: read it alone with ' +
  '`baip-lens project --cf --app <name>`, where it does not share the packages one scan keeps ' +
  'with the other apps of a project run, and restage it when the lockfile npm wrote for its ' +
  'installed packages is the one that is not valid.';

const REFERENCES = [
  'https://docs.npmjs.com/cli/v11/configuring-npm/package-lock-json',
  owaspUrl('A03:2025'),
];

type Counts = Record<(typeof REASONS)[number], number>;

/** The packages not kept, per reason, summed over the lockfiles of a project. */
function notKeptCounts(dependencies: RawProjectDependencies): Counts {
  const counts: Counts = {
    otherRegistry: 0,
    git: 0,
    file: 0,
    link: 0,
    bundled: 0,
    unknown: 0,
    excluded: 0,
    invalid: 0,
  };
  for (const lockfile of dependencies.lockfiles) {
    for (const reason of REASONS) counts[reason] += lockfile.notKept[reason];
  }
  return counts;
}

/**
 * npm lockfiles that were found and whose packages are not in the list: not
 * opened (beyond the limit on lockfiles or on their bytes), or opened and
 * not usable. A yarn or pnpm lockfile is not one of them: it is never read,
 * and `DEP_LOCKFILE_MISSING` speaks for it.
 */
function lockfilesNotRead(dependencies: RawProjectDependencies): number {
  const failed = dependencies.lockfiles.filter(
    ({ status }) =>
      status === 'unreadable' || status === 'too-large' || status === 'too-many-packages',
  );
  return dependencies.lockfilesNotRead + failed.length;
}

function findingFor(context: AnalyzerContext, project: RawProject): Finding | undefined {
  // null: a snapshot written before lockfiles were read says nothing about them.
  if (project.dependencies === null) return undefined;
  const counts = notKeptCounts(project.dependencies);
  const notRead = lockfilesNotRead(project.dependencies);
  const notLookedUp = REASONS.filter((reason) => reason !== OWN_CODE).reduce(
    (sum, reason) => sum + counts[reason],
    0,
  );
  if (notLookedUp + notRead === 0) return undefined;
  return projectFinding(context, project, {
    id: RULE_ID,
    title: notChecked.rule.title,
    subject: SUBJECT,
    severity: SEVERITY,
    evidence: {
      ...counts,
      lockfilesNotRead: notRead,
      checked: project.dependencies.packages.length,
    },
    remediation: REMEDIATION,
    references: [...REFERENCES],
  });
}

/**
 * DEP_NOT_CHECKED: some packages of the lockfiles are never looked up,
 * because they do not come from the public npm registry, were excluded, or
 * sit in a lockfile that was not read. The finding counts them by reason and
 * names none. See docs/rules.md.
 */
export const notChecked: Analyzer = {
  rule: {
    id: RULE_ID,
    title: 'Some packages of the npm lockfiles were not checked',
    description:
      'Packages that were not resolved from the public npm registry (another registry, git, a local file, bundled, unknown source), that were excluded, or that sit in a lockfile that was not read are never looked up. They are counted by reason, and nothing of their lockfile entries is kept, not even a name. Local folders of the project (workspace members) are counted too, but alone they raise no finding.',
    roles: [],
    owasp: ['A03:2025'],
    helpUri: ruleHelpUri(RULE_ID),
  },
  requires: ['collect.dependencies'],
  analyze(context): Finding[] {
    return context.raw.projects.flatMap((project) => findingFor(context, project) ?? []);
  },
};
