import type { CheckResult, ReportData } from '@baip-lens/model';
import { formatDate } from './format';

/**
 * Plain-language phrases per rule, for readers who are not developers.
 * `n` is the number of apps affected for a Cloud Foundry rule and the number
 * of findings for a project rule, where one project yields many findings
 * (one per service, entity, route, package, ...).
 */
const RULE_PHRASES: Record<string, (n: number) => string> = {
  RUNTIME_NODE_EOL: (n) =>
    `${n} ${run(n)} a Node.js version that no longer receives security fixes`,
  RUNTIME_JAVA_EOL: (n) => `${n} ${run(n)} a Java version that no longer receives security fixes`,
  BUILDPACK_OUTDATED: (n) => `${n} ${were(n)} built with an outdated buildpack`,
  STACK_DEPRECATED: (n) => `${n} ${run(n)} on a deprecated operating system stack`,
  APP_IDLE: (n) => `${n} ${look(n)} unused`,
  APP_NO_RECENT_DEPLOY: (n) => `${n} ${have(n)} not been deployed in over a year`,
  UI5_OUT_OF_MAINTENANCE: (n) => `${n} ${use(n)} a SAPUI5 version that is out of maintenance`,
  SAP_PKG_OUTDATED: (n) => `${n} ${use(n)} outdated SAP libraries`,
  DEP_KNOWN_CVE: (n) => `${count(n, 'npm package')} ${have(n)} a known vulnerability`,
  ENV_SECRET_PLAINTEXT: (n) => `${n} ${have(n)} environment variable names that look like secrets`,
  CAP_MOCKED_AUTH_IN_PROD: (n) =>
    `mocked authentication is configured for production${inProjects(n)}`,
  CAP_MOCKED_USER_PASSWORD: (n) =>
    `mocked users carry passwords in the project configuration${inProjects(n)}`,
  CAP_AUDITLOG_MISSING: (n) =>
    `personal data is modelled but audit logging is not set up${inProjects(n)}`,
  CAP_AUDITLOG_NOT_BOUND: (n) =>
    `audit logging is installed but no audit log service is bound${inProjects(n)}`,
  CAP_PERSONAL_DATA_UNANNOTATED: (n) =>
    `${count(n, 'entity', 'entities')} ${hold(n)} personal data without @PersonalData annotations`,
  CAP_SERVICE_NO_RESTRICTION: (n) =>
    `${count(n, 'service')} ${is(n)} open to every authenticated user`,
  CAP_ROLE_NOT_IN_XSUAA: (n) =>
    `${count(n, 'role')} used in the CDS model ${have(n)} no scope in the XSUAA descriptor`,
  XSUAA_SCOPE_UNUSED: (n) =>
    `${count(n, 'scope')} ${is(n)} defined but not referenced by any role template`,
  APPROUTER_ROUTE_NO_AUTH: (n) =>
    `${count(n, 'approuter route')} ${forward(n)} requests without authentication`,
  APPROUTER_CSRF_DISABLED: (n) =>
    `${count(n, 'authenticated approuter route')} ${have(n)} CSRF protection disabled`,
  DEPLOY_ARTIFACT_IN_REPO: (n) =>
    `${count(n, 'deployment archive')} (.mtar) ${is(n)} not ignored by git`,
  SEED_DATA_SENSITIVE: (n) =>
    `${count(n, 'seed data column')} ${contain(n)} card numbers, IBANs or secrets`,
  UI5_BOOTSTRAP_EXTERNAL: (n) =>
    `${count(n, 'page')} ${load(n)} SAPUI5 from an external CDN without integrity protection`,
  DEP_DEPRECATED: (n) => `${count(n, 'npm package')} ${is(n)} deprecated`,
  DEP_LOCKFILE_MISSING: (n) =>
    `dependencies are declared but no npm lockfile could be read${inProjects(n)}`,
  DEP_NOT_CHECKED: (n) => `some packages of the npm lockfiles were not checked${inProjects(n)}`,
};

const run = (n: number) => (n === 1 ? 'runs' : 'run');
const were = (n: number) => (n === 1 ? 'was' : 'were');
const look = (n: number) => (n === 1 ? 'looks' : 'look');
const have = (n: number) => (n === 1 ? 'has' : 'have');
const use = (n: number) => (n === 1 ? 'uses' : 'use');
const is = (n: number) => (n === 1 ? 'is' : 'are');
const hold = (n: number) => (n === 1 ? 'holds' : 'hold');
const forward = (n: number) => (n === 1 ? 'forwards' : 'forward');
const contain = (n: number) => (n === 1 ? 'contains' : 'contain');
const load = (n: number) => (n === 1 ? 'loads' : 'load');
const count = (n: number, noun: string, plural = `${noun}s`) => `${n} ${n === 1 ? noun : plural}`;
const apps = (n: number) => count(n, 'app');
const findings = (n: number) => count(n, 'finding');
/** Rules that fire once per project read as a statement; the count matters only across projects. */
const inProjects = (n: number) => (n === 1 ? '' : ` in ${n} projects`);

type Scope = ReportData['scope'];

/** A scan of local project files (`baip-lens project`) rather than of a CF org. */
export function isProjectScope(scope: Scope): boolean {
  return scope.orgs.length === 0 && (scope.projects?.length ?? 0) > 0;
}

/** Every inventory row is a local project, so app-only columns and grouping make no sense. */
export function isProjectInventory(apps: ReportData['apps']): boolean {
  return apps.length > 0 && apps.every((app) => app.kind === 'project');
}

/** "acme-prod", "acme-prod / prod" when the scan was limited to spaces, or "acme-incidents" for a project. */
export function scopeLabel(scope: Scope): string {
  if (isProjectScope(scope)) return (scope.projects ?? []).join(', ');
  const orgs = scope.orgs.join(', ');
  return scope.spaces?.length ? `${orgs} / ${scope.spaces.join(', ')}` : orgs;
}

/** "acme-prod", "space prod of acme-prod" or "project acme-incidents" for a sentence. */
export function scopePhrase(scope: Scope): string {
  if (isProjectScope(scope)) {
    const projects = scope.projects ?? [];
    return `project${projects.length === 1 ? '' : 's'} ${projects.join(', ')}`;
  }
  const orgs = scope.orgs.join(', ');
  if (!scope.spaces?.length) return orgs;
  return `space${scope.spaces.length === 1 ? '' : 's'} ${scope.spaces.join(', ')} of ${orgs}`;
}

/** The three rules with the most affected apps (CF) or findings (project), as phrases. */
function topRulePhrases(data: ReportData, perFinding: boolean): string[] {
  const byRule = new Map<string, Set<string>>();
  data.findings.forEach((f, index) => {
    const key = perFinding ? String(index) : f.app.guid;
    (byRule.get(f.id) ?? byRule.set(f.id, new Set()).get(f.id))?.add(key);
  });
  return [...byRule.entries()]
    .sort((a, b) => b[1].size - a[1].size)
    .slice(0, 3)
    .map(([id, keys]) => {
      const phrase = RULE_PHRASES[id];
      const rule = data.rules.find((r) => r.id === id);
      return phrase ? phrase(keys.size) : `${keys.size} ${have(keys.size)} "${rule?.title ?? id}"`;
    });
}

/**
 * Three to four sentences a manager can read without knowing Cloud Foundry.
 * Everything is computed from the report data, so it is always true of the
 * scan being shown.
 */
export function startHereSentences(data: ReportData): string[] {
  const sentences: string[] = [];
  const project = isProjectScope(data.scope);
  const where = scopePhrase(data.scope);
  const when = formatDate(data.scannedAt);
  if (project) {
    const n = data.scope.projects?.length ?? 0;
    sentences.push(`The ${where} ${were(n)} scanned on ${when}.`);
  } else {
    sentences.push(
      `${apps(data.summary.apps)} in ${where} ${were(data.summary.apps)} scanned on ${when}.`,
    );
    // `scan --previous`: say where a span of scans in a finding comes from,
    // only when traffic was read and the rule that uses it ran.
    const previous = data.options.previousScannedAt;
    const ran = (id: string) => data.checks.some((c) => c.id === id && c.status === 'ran');
    if (
      previous !== null &&
      previous !== undefined &&
      ran('collect.traffic') &&
      ran('rule.APP_IDLE')
    ) {
      sentences.push(
        `Whether apps are used also counts the earlier scans, up to the one of ${formatDate(previous)}.`,
      );
    }
  }

  const affected = project
    ? data.findings.length
    : new Set(data.findings.map((f) => f.app.guid)).size;
  if (affected === 0) {
    sentences.push('No rule found a problem in the checks that ran.');
  } else {
    const subject = project ? findings(affected) : apps(affected);
    sentences.push(
      `${subject} need${affected === 1 ? 's' : ''} attention: ${topRulePhrases(data, project).join('; ')}.`,
    );
  }

  const skipped = data.checks.filter((check) => check.status === 'skipped');
  if (skipped.length > 0) {
    const checks = `${skipped.length} check${skipped.length === 1 ? '' : 's'}`;
    // Why they did not run is said the same way for both kinds of scan: a check that was
    // turned off on purpose never reads as one that could not run.
    sentences.push(
      `${checks} ${skippedPhrase(skipped)}, so some things were not looked at. ` +
        `That is not a problem with your ${project ? 'project' : 'apps'}.`,
    );
  }
  sentences.push(
    project
      ? projectReadSentence(data)
      : 'Nothing in your account was changed: this scan only read information.',
  );
  return sentences;
}

/**
 * The two sources a project scan asks about its public npm packages, each
 * with the check that records the lookup and the name a reader knows it by.
 */
const LOOKUP_SOURCES = [
  { check: 'collect.osv', name: 'OSV.dev' },
  { check: 'collect.npm-deprecations', name: 'the npm registry' },
] as const;

/** A lookup that was skipped for one of these reasons made no request. */
const NOT_ASKED: readonly (string | undefined)[] = ['disabled', 'dependency_skipped'];

/**
 * The sources this scan asked, by name. A source counts as asked when the
 * lookup was on, had a package to ask about, and the report holds the check
 * of that source, unless the check was skipped before any request: turned
 * off, or left out because the lockfiles were not read. A check skipped for
 * another reason (the source could not be reached, or sent something
 * unexpected) was asked: names may have been sent. A report written before a
 * source was built has no check for it, and that source is not named.
 *
 * A scan whose lockfiles held no public package made no request, and records
 * both checks as ran: `summary.packagesToLookUp` is then 0, and no source is
 * named. A report written before that count was has none, and reads as
 * before: by its checks alone.
 */
function sourcesAsked(data: ReportData): string[] {
  if (!data.options.dependencyCheck) return [];
  if (data.summary.packagesToLookUp === 0) return [];
  return LOOKUP_SOURCES.filter(({ check }) =>
    data.checks.some(
      (c) => c.id === check && !(c.status === 'skipped' && NOT_ASKED.includes(c.reasonCode)),
    ),
  ).map(({ name }) => name);
}

/**
 * What a project scan did, as the last sentence: it read files, and it looked
 * packages up when it did. The files are those of a folder for
 * `project --path`, and those of the deployed app or apps for `project --cf`,
 * which reads them through a CF API (the scope then names the endpoint).
 */
function projectReadSentence(data: ReportData): string {
  const several = (data.scope.projects?.length ?? 0) > 1;
  const deployed = data.scope.apiEndpoint !== undefined;
  const ofApps = `files of the deployed ${several ? 'apps' : 'app'}`;
  const asked = sourcesAsked(data);
  if (asked.length === 0) {
    const files = deployed ? ofApps : 'files in the project folder';
    return `Nothing in your project was changed: this scan only read ${files}.`;
  }
  // The lookup of the npm packages is the one thing a project scan asks anybody else.
  const files = deployed ? ofApps : 'files of the project';
  const whose = deployed && several ? 'their' : 'its';
  return (
    `Nothing in your project was changed: this scan read ${files} and looked ${whose} ` +
    `public npm packages up on ${asked.join(' and ')}.`
  );
}

/**
 * What stopped the skipped checks, as the words after "N check(s)": the role
 * only when a missing role is all that stopped them (a check that depends on a
 * forbidden one counts too), never for a check that was turned off or whose
 * service is absent or did not answer. Twin of `skippedPhrase` in
 * packages/cli/src/checks.ts, which the UI build cannot import.
 */
export function skippedPhrase(skipped: readonly CheckResult[]): string {
  const codes = skipped.map((check) => check.reasonCode);
  if (
    codes.includes('insufficient_role') &&
    codes.every((code) => code === 'insufficient_role' || code === 'dependency_skipped')
  ) {
    return 'could not run with your role';
  }
  if (codes.length > 0 && codes.every((code) => code === 'disabled')) {
    return codes.length === 1 ? 'was turned off' : 'were turned off';
  }
  return 'did not run';
}
