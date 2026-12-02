import type { ReportData, SkipReasonCode } from '@baip-lens/model';
import { describe, expect, it } from 'vitest';
import projectSample from '../test/fixtures/report-project.json';
import sample from '../test/fixtures/report.json';
import {
  isProjectInventory,
  isProjectScope,
  scopeLabel,
  scopePhrase,
  startHereSentences,
} from './summary';

const data = sample as unknown as ReportData;
const project = projectSample as unknown as ReportData;

/** The sample with these checks skipped, each for its reason code. */
function skipping(codes: Record<string, SkipReasonCode>): ReportData {
  const checks = data.checks.map((check) => {
    const reasonCode = codes[check.id];
    return reasonCode === undefined
      ? check
      : { ...check, status: 'skipped' as const, reason: 'test', reasonCode };
  });
  const checksSkipped = checks.filter((check) => check.status === 'skipped').length;
  expect(checksSkipped).toBe(Object.keys(codes).length);
  return { ...data, checks, summary: { ...data.summary, checksSkipped } };
}

describe('startHereSentences', () => {
  it('summarises the sample scan in plain language', () => {
    const s = startHereSentences(data);
    expect(s[0]).toBe('8 apps in acme-prod were scanned on Sep 29, 2026.');
    // The sample carries the traffic history of an earlier scan forward (scan --previous).
    expect(s[1]).toBe(
      'Whether apps are used also counts the earlier scans, up to the one of Sep 22, 2026.',
    );
    expect(s[2]).toBe(
      '4 apps need attention: 3 have not been deployed in over a year; 3 look unused.',
    );
    expect(s.at(-1)).toBe('Nothing in your account was changed: this scan only read information.');
  });

  it('says nothing about earlier scans when none was carried forward', () => {
    const alone = { ...data, options: { ...data.options, previousScannedAt: null } };
    expect(startHereSentences(alone).join(' ')).not.toContain('earlier scans');
  });

  it('says nothing about earlier scans when traffic was not read or APP_IDLE did not run', () => {
    for (const id of ['collect.traffic', 'rule.APP_IDLE']) {
      const s = startHereSentences(skipping({ [id]: 'dependency_skipped' }));
      expect(s.join(' ')).not.toContain('earlier scans');
    }
  });

  it('says when nothing was found and when checks were skipped', () => {
    const skipped = skipping({
      'collect.routes': 'insufficient_role',
      'collect.traffic': 'dependency_skipped',
    });
    const s = startHereSentences({
      ...skipped,
      findings: [],
      summary: { ...skipped.summary, findings: 0 },
    });
    expect(s).toEqual([
      '8 apps in acme-prod were scanned on Sep 29, 2026.',
      'No rule found a problem in the checks that ran.',
      '2 checks could not run with your role, so some things were not looked at. That is not a problem with your apps.',
      'Nothing in your account was changed: this scan only read information.',
    ]);
  });

  it('blames the role only when a missing role is what stopped the checks', () => {
    // Every case skips the traffic check, so no sentence about earlier scans comes first.
    const sentence = (codes: Record<string, SkipReasonCode>) =>
      startHereSentences(skipping(codes))[2];
    expect(sentence({ 'collect.traffic': 'disabled' })).toBe(
      '1 check was turned off, so some things were not looked at. That is not a problem with your apps.',
    );
    expect(sentence({ 'collect.traffic': 'unavailable' })).toBe(
      '1 check did not run, so some things were not looked at. That is not a problem with your apps.',
    );
    expect(sentence({ 'collect.traffic': 'error' })).toMatch(/^1 check did not run, /);
    expect(
      sentence({ 'collect.droplets': 'insufficient_role', 'collect.traffic': 'unavailable' }),
    ).toMatch(/^2 checks did not run, /);
  });

  it('names the space when the scan was limited to one', () => {
    const scope = { ...data.scope, spaces: ['prod'] };
    expect(startHereSentences({ ...data, scope })[0]).toBe(
      '8 apps in space prod of acme-prod were scanned on Sep 29, 2026.',
    );
    expect(scopeLabel(scope)).toBe('acme-prod / prod');
    expect(scopePhrase({ ...scope, spaces: ['dev', 'qa'] })).toBe('spaces dev, qa of acme-prod');
    expect(scopeLabel(data.scope)).toBe('acme-prod');
  });

  it('describes a project scan by its findings', () => {
    const s = startHereSentences(project);
    expect(s).toEqual([
      'The project acme-incidents was scanned on Sep 29, 2026.',
      '26 findings need attention: 6 npm packages have a known vulnerability; 3 pages load SAPUI5 from an external CDN without integrity protection; 2 seed data columns contain card numbers, IBANs or secrets.',
      'Nothing in your project was changed: this scan read files of the project and looked its public npm packages up on OSV.dev and the npm registry.',
    ]);
  });

  it('says that a project scan only read files when no package was looked up', () => {
    const offline = { ...project, options: { ...project.options, dependencyCheck: false } };
    expect(startHereSentences(offline).at(-1)).toBe(
      'Nothing in your project was changed: this scan only read files in the project folder.',
    );
    expect(startHereSentences(project).at(-1)).toContain('looked its public npm packages up');
  });

  it('counts findings, not projects, per project rule', () => {
    const open = project.findings.find((f) => f.id === 'CAP_SERVICE_NO_RESTRICTION')!;
    const twice = [open, { ...open, location: { file: 'srv/other.cds' } }];
    // The sentence counts the skipped checks themselves, not the summary figure.
    const checks = project.checks.map((check, i) =>
      i === 0
        ? { ...check, status: 'skipped' as const, reason: 'test', reasonCode: 'error' as const }
        : check,
    );
    const s = startHereSentences({
      ...project,
      checks,
      findings: twice,
      summary: { ...project.summary, findings: 2, checksSkipped: 1 },
    });
    expect(s[1]).toBe(
      '2 findings need attention: 2 services are open to every authenticated user.',
    );
    expect(s[2]).toBe(
      '1 check did not run, so some things were not looked at. That is not a problem with your project.',
    );
  });

  it('has a phrase for every project rule', () => {
    const projectRules = project.rules.filter(
      (r) => r.roles.length === 0 && r.id !== 'APP_NO_RECENT_DEPLOY',
    );
    // The thirteen project rules and the four dependency rules.
    expect(projectRules).toHaveLength(17);
    for (const rule of projectRules) {
      const finding = { ...project.findings[0]!, id: rule.id };
      const s = startHereSentences({ ...project, findings: [finding, finding] });
      // The fallback wording quotes the rule title; a phrase never does.
      expect(s[1]).not.toContain(`"${rule.title}"`);
    }
  });

  it('counts the vulnerable packages, one per finding, in words that fit one and many', () => {
    const vulnerable = project.findings.filter((f) => f.id === 'DEP_KNOWN_CVE');
    expect(vulnerable).toHaveLength(6);
    expect(startHereSentences({ ...project, findings: vulnerable })[1]).toBe(
      '6 findings need attention: 6 npm packages have a known vulnerability.',
    );
    expect(startHereSentences({ ...project, findings: vulnerable.slice(0, 1) })[1]).toBe(
      '1 finding needs attention: 1 npm package has a known vulnerability.',
    );
    // Worded like the rule next to it: both count packages.
    const both = project.findings.filter(
      (f) => f.id === 'DEP_KNOWN_CVE' || f.id === 'DEP_DEPRECATED',
    );
    expect(startHereSentences({ ...project, findings: both })[1]).toBe(
      '8 findings need attention: 6 npm packages have a known vulnerability; 2 npm packages are deprecated.',
    );
  });

  it('counts the deprecated packages, one per finding', () => {
    const deprecated = project.findings.filter((f) => f.id === 'DEP_DEPRECATED');
    expect(deprecated).toHaveLength(2);
    expect(startHereSentences({ ...project, findings: deprecated })[1]).toBe(
      '2 findings need attention: 2 npm packages are deprecated.',
    );
    expect(startHereSentences({ ...project, findings: deprecated.slice(0, 1) })[1]).toBe(
      '1 finding needs attention: 1 npm package is deprecated.',
    );
  });

  it('words the dependency rules as statements about the project, counted only across projects', () => {
    const notChecked = project.findings.find((f) => f.id === 'DEP_NOT_CHECKED')!;
    const missing = { ...notChecked, id: 'DEP_LOCKFILE_MISSING' };
    expect(startHereSentences({ ...project, findings: [notChecked] })[1]).toBe(
      '1 finding needs attention: some packages of the npm lockfiles were not checked.',
    );
    expect(startHereSentences({ ...project, findings: [missing] })[1]).toBe(
      '1 finding needs attention: dependencies are declared but no npm lockfile could be read.',
    );
    const other = { ...missing, app: { ...missing.app, guid: 'project:other', name: 'other' } };
    expect(startHereSentences({ ...project, findings: [missing, other, notChecked] })[1]).toBe(
      '3 findings need attention: dependencies are declared but no npm lockfile could be read in 2 projects; some packages of the npm lockfiles were not checked.',
    );
  });

  it('labels the scope of a project scan', () => {
    expect(isProjectScope(project.scope)).toBe(true);
    expect(isProjectScope(data.scope)).toBe(false);
    expect(scopeLabel(project.scope)).toBe('acme-incidents');
    expect(scopePhrase(project.scope)).toBe('project acme-incidents');
    expect(scopePhrase({ orgs: [], projects: ['a', 'b'] })).toBe('projects a, b');
    expect(isProjectInventory(project.apps)).toBe(true);
    expect(isProjectInventory(data.apps)).toBe(false);
    expect(isProjectInventory([])).toBe(false);
  });

  it('falls back to the rule title for rules without a phrase', () => {
    const finding = { ...data.findings[0]!, id: 'SOMETHING_NEW' };
    const s = startHereSentences({
      ...data,
      findings: [finding],
      rules: [...data.rules, { ...data.rules[0]!, id: 'SOMETHING_NEW', title: 'Something new' }],
    });
    expect(s).toContain('1 app needs attention: 1 has "Something new".');
  });
});

/*
 * What a project scan says it did. The lookup of the public npm packages is
 * the one thing such a scan asks anybody else, so the last sentence names the
 * sources that were asked, and only those: it is built from the checks the
 * report holds.
 */
describe('what a project scan says it did', () => {
  const OSV = 'collect.osv';
  const REGISTRY = 'collect.npm-deprecations';
  /** How the report holds the check of a source: it ran, it was skipped for a reason, or it is not there. */
  type Lookup = 'ran' | SkipReasonCode | null;

  /** The project sample with the two checks of the lookup as given. */
  function looking(osv: Lookup, registry: Lookup, base: ReportData = project): ReportData {
    const as: Record<string, Lookup> = { [OSV]: osv, [REGISTRY]: registry };
    const checks = base.checks
      .filter((check) => as[check.id] !== null)
      .map((check) => {
        const lookup = as[check.id];
        return lookup === undefined || lookup === null || lookup === 'ran'
          ? check
          : { ...check, status: 'skipped' as const, reason: 'test', reasonCode: lookup };
      });
    return { ...base, checks };
  }

  /** The same report as `project --cf` writes it for these apps: read through a CF API. */
  function deployed(data: ReportData, ...apps: string[]): ReportData {
    const scope = { ...data.scope, apiEndpoint: 'https://api.cf.example.org', projects: apps };
    return { ...data, scope };
  }

  const last = (data: ReportData): string => startHereSentences(data).at(-1) ?? '';
  const FILES_ONLY =
    'Nothing in your project was changed: this scan only read files in the project folder.';
  const asked = (sources: string): string =>
    `Nothing in your project was changed: this scan read files of the project and looked its public npm packages up on ${sources}.`;

  it('has both checks of the lookup in the sample, and both ran', () => {
    expect(project.options.dependencyCheck).toBe(true);
    expect(
      project.checks.filter((c) => c.id === OSV || c.id === REGISTRY).map((c) => c.status),
    ).toEqual(['ran', 'ran']);
    expect(project.scope.apiEndpoint).toBeUndefined();
  });

  it('names both sources when both were asked', () => {
    expect(last(looking('ran', 'ran'))).toBe(asked('OSV.dev and the npm registry'));
  });

  it('names OSV.dev alone for a report written before the npm registry was asked', () => {
    // The lookup was on, and the report has the check of one source only.
    const before = looking('ran', null);
    expect(before.checks.some((check) => check.id === REGISTRY)).toBe(false);
    expect(before.options.dependencyCheck).toBe(true);
    expect(last(before)).toBe(asked('OSV.dev'));
  });

  it('names the npm registry alone when only its check is there', () => {
    expect(last(looking(null, 'ran'))).toBe(asked('the npm registry'));
  });

  it.each(['unavailable', 'error'] as const)(
    'names a source that was asked and did not answer (%s): names may have been sent',
    (code) => {
      expect(last(looking(code, 'ran'))).toBe(asked('OSV.dev and the npm registry'));
      expect(last(looking('ran', code))).toBe(asked('OSV.dev and the npm registry'));
      expect(last(looking(code, code))).toBe(asked('OSV.dev and the npm registry'));
      expect(last(looking(code, null))).toBe(asked('OSV.dev'));
    },
  );

  it.each(['disabled', 'dependency_skipped'] as const)(
    'does not name a source whose lookup was skipped before any request (%s)',
    (code) => {
      expect(last(looking(code, code))).toBe(FILES_ONLY);
      expect(last(looking('ran', code))).toBe(asked('OSV.dev'));
      expect(last(looking(code, 'ran'))).toBe(asked('the npm registry'));
      expect(last(looking(code, null))).toBe(FILES_ONLY);
    },
  );

  it('says that only files were read when the lookup was off, whatever the checks say', () => {
    const off = { ...project, options: { ...project.options, dependencyCheck: false } };
    expect(last(off)).toBe(FILES_ONLY);
    expect(last(looking('disabled', 'disabled', off))).toBe(FILES_ONLY);
  });

  it('reads as before for a report written before the lookup existed', () => {
    // No option and no check of a lookup: such a report says nothing about one.
    const options: Partial<ReportData['options']> = { ...project.options };
    delete options.dependencyCheck;
    expect(options).not.toHaveProperty('dependencyCheck');
    const old = { ...looking(null, null), options } as unknown as ReportData;
    expect(old.checks.map((check) => check.id)).not.toContain(OSV);
    expect(startHereSentences(old)).toEqual([
      'The project acme-incidents was scanned on Sep 29, 2026.',
      startHereSentences(project)[1],
      FILES_ONLY,
    ]);
    // On, and no check of either source: nothing says that anybody was asked.
    expect(last(looking(null, null))).toBe(FILES_ONLY);
  });

  /*
   * A scan whose lockfiles held no public package (no lockfile, a yarn lockfile only, every
   * package from a company registry) made no request, and still records both lookups as ran.
   * The report counts the packages that were asked about, and the sentence follows the count.
   */
  describe('when the lookup had no package to ask about', () => {
    /** The report with this count of packages; without one, as an earlier version wrote it. */
    function counting(count: number | undefined, base: ReportData = project): ReportData {
      const summary = { ...base.summary };
      delete summary.packagesLookedUp;
      if (count !== undefined) summary.packagesLookedUp = count;
      return { ...base, summary };
    }

    it('has the count in the sample: its nine public packages were asked about', () => {
      expect(project.summary.packagesLookedUp).toBe(9);
      expect(last(project)).toBe(asked('OSV.dev and the npm registry'));
    });

    it('says that only files were read, although both lookups are recorded as ran', () => {
      const none = counting(0);
      expect(
        none.checks.filter((c) => c.id === OSV || c.id === REGISTRY).map((c) => c.status),
      ).toEqual(['ran', 'ran']);
      expect(none.options.dependencyCheck).toBe(true);
      expect(last(none)).toBe(FILES_ONLY);
      expect(startHereSentences(none).join(' ')).not.toMatch(/OSV\.dev|npm registry|looked/);
    });

    it('names the sources as soon as one package was asked about', () => {
      expect(last(counting(1))).toBe(asked('OSV.dev and the npm registry'));
      expect(last(looking('ran', 'dependency_skipped', counting(1)))).toBe(asked('OSV.dev'));
    });

    it('reads a report without the count as before: by its checks', () => {
      const before = counting(undefined);
      expect(before.summary).not.toHaveProperty('packagesLookedUp');
      expect(last(before)).toBe(asked('OSV.dev and the npm registry'));
      expect(last(looking('ran', null, before))).toBe(asked('OSV.dev'));
      expect(last(looking('disabled', 'disabled', before))).toBe(FILES_ONLY);
    });

    it('says the same of deployed apps: only their files were read', () => {
      expect(last(deployed(counting(0), 'acme-srv'))).toBe(
        'Nothing in your project was changed: this scan only read files of the deployed app.',
      );
      expect(last(deployed(counting(0), 'acme-srv', 'acme-ui'))).toBe(
        'Nothing in your project was changed: this scan only read files of the deployed apps.',
      );
    });
  });

  describe('for deployed apps', () => {
    it('speaks of the files of the deployed app, not of a project folder', () => {
      const one = deployed(project, 'acme-srv');
      expect(startHereSentences(one)[0]).toBe('The project acme-srv was scanned on Sep 29, 2026.');
      expect(last(looking('ran', 'ran', one))).toBe(
        'Nothing in your project was changed: this scan read files of the deployed app and looked its public npm packages up on OSV.dev and the npm registry.',
      );
      expect(last(looking('ran', null, one))).toBe(
        'Nothing in your project was changed: this scan read files of the deployed app and looked its public npm packages up on OSV.dev.',
      );
      expect(last(looking('disabled', 'disabled', one))).toBe(
        'Nothing in your project was changed: this scan only read files of the deployed app.',
      );
    });

    it('speaks of the apps and their packages when a deployed project has several', () => {
      const several = deployed(project, 'acme-srv', 'acme-ui');
      expect(last(looking('ran', 'ran', several))).toBe(
        'Nothing in your project was changed: this scan read files of the deployed apps and looked their public npm packages up on OSV.dev and the npm registry.',
      );
      expect(last(looking('unavailable', 'ran', several))).toContain(
        'looked their public npm packages up on OSV.dev and the npm registry.',
      );
      expect(last(looking('dependency_skipped', 'dependency_skipped', several))).toBe(
        'Nothing in your project was changed: this scan only read files of the deployed apps.',
      );
      for (const sentence of [last(several), last(looking(null, null, several))]) {
        expect(sentence).not.toContain('folder');
      }
    });
  });

  describe('about the checks that were skipped', () => {
    const skippedSentence = (data: ReportData): string | undefined =>
      startHereSentences(data).find((sentence) => / checks? /.test(sentence));
    /** The sample with these checks skipped, each for its reason code. */
    function skippingProject(codes: Record<string, SkipReasonCode>): ReportData {
      const checks = project.checks.map((check) => {
        const reasonCode = codes[check.id];
        return reasonCode === undefined
          ? check
          : { ...check, status: 'skipped' as const, reason: 'test', reasonCode };
      });
      expect(checks.filter((check) => check.status === 'skipped')).toHaveLength(
        Object.keys(codes).length,
      );
      return { ...project, checks };
    }
    const AFTER = ', so some things were not looked at. That is not a problem with your project.';

    it('says nothing when every check ran', () => {
      expect(skippedSentence(project)).toBeUndefined();
      expect(startHereSentences(project)).toHaveLength(3);
    });

    it('says that checks were turned off when that is all that stopped them, never that they could not run', () => {
      const off = skippingProject({ [OSV]: 'disabled', [REGISTRY]: 'disabled' });
      expect(skippedSentence(off)).toBe(`2 checks were turned off${AFTER}`);
      expect(skippedSentence(skippingProject({ [OSV]: 'disabled' }))).toBe(
        `1 check was turned off${AFTER}`,
      );
      for (const sentence of startHereSentences(off)) expect(sentence).not.toContain('could not');
    });

    it('says that checks did not run when something else stopped one of them', () => {
      // --no-dependency-check: two lookups turned off, and the two rules that read their answers.
      const withRules = skippingProject({
        [OSV]: 'disabled',
        [REGISTRY]: 'disabled',
        'rule.DEP_KNOWN_CVE': 'dependency_skipped',
        'rule.DEP_DEPRECATED': 'dependency_skipped',
      });
      expect(skippedSentence(withRules)).toBe(`4 checks did not run${AFTER}`);
      expect(skippedSentence(skippingProject({ [REGISTRY]: 'unavailable' }))).toBe(
        `1 check did not run${AFTER}`,
      );
      expect(skippedSentence(skippingProject({ [OSV]: 'error', [REGISTRY]: 'disabled' }))).toBe(
        `2 checks did not run${AFTER}`,
      );
    });

    it('blames the role when a missing role is all that stopped them, as for a landscape scan', () => {
      const forbidden = skippingProject({
        'collect.project': 'insufficient_role',
        'collect.dependencies': 'dependency_skipped',
      });
      expect(skippedSentence(deployed(forbidden, 'acme-srv'))).toBe(
        `2 checks could not run with your role${AFTER}`,
      );
    });
  });

  it('keeps the wording of a landscape scan, whatever its report holds of a lookup', () => {
    const plain = startHereSentences(data);
    expect(plain).toEqual([
      '8 apps in acme-prod were scanned on Sep 29, 2026.',
      'Whether apps are used also counts the earlier scans, up to the one of Sep 22, 2026.',
      '4 apps need attention: 3 have not been deployed in over a year; 3 look unused.',
      'Nothing in your account was changed: this scan only read information.',
    ]);
    // A landscape scan looks no package up; a report that claimed otherwise reads the same.
    const lookupChecks = project.checks.filter((c) => c.id === OSV || c.id === REGISTRY);
    const claimed = {
      ...data,
      options: { ...data.options, dependencyCheck: true },
      checks: [...data.checks, ...lookupChecks],
    };
    expect(startHereSentences(claimed)).toEqual(plain);
    // Its skipped checks are worded as before, with "your apps".
    const skipped = startHereSentences(skipping({ 'collect.routes': 'unavailable' }));
    expect(skipped).toContain(
      '1 check did not run, so some things were not looked at. That is not a problem with your apps.',
    );
    // A rule of the landscape scan still counts apps.
    const idle = data.findings.filter((f) => f.id === 'APP_IDLE');
    expect(startHereSentences({ ...data, findings: idle })).toContain(
      '3 apps need attention: 3 look unused.',
    );
  });
});
