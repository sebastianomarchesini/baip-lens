import { describe, expect, it } from 'vitest';
import { RULE_ID, deprecated } from '../../../src/analyzers/dependencies/deprecated.js';
import { type AnalysisResult, analyze } from '../../../src/analyzers/index.js';
import { ruleHelpUri } from '../../../src/analyzers/types.js';
import type { CheckResult } from '../../../src/model/check.js';
import { criticality } from '../../../src/model/criticality.js';
import { type Finding, FindingSchema } from '../../../src/model/finding.js';
import { owaspUrl } from '../../../src/model/owasp.js';
import {
  type RawData,
  type RawDeprecation,
  RawDeprecationSchema,
  type RawLockedPackage,
  type RawProject,
} from '../../../src/model/raw.js';
import { RuleMetaSchema } from '../../../src/model/snapshot.js';
import {
  DEPENDENCIES_COLLECTOR,
  DEPENDENCIES_COLLECTOR_SKIPPED,
  NOW,
  NPM_DEPRECATIONS_COLLECTOR,
  NPM_DEPRECATIONS_COLLECTOR_SKIPPED,
  OSV_COLLECTOR,
  OSV_COLLECTOR_SKIPPED,
  POISON,
  PROJECT_COLLECTOR,
  PROJECT_COLLECTOR_SKIPPED,
  advisory,
  dependencies,
  deprecation,
  expectNoValueLeak,
  lockedPackage,
  lockfile,
  rawData,
  rawProject,
  vulnerablePackage,
} from '../../support/project.js';
import { poisonedProject } from './poisoned.js';

/*
 * Package names and messages are invented: nothing here repeats what the
 * real registry says about a real package.
 */
const HTTP = 'baip-fixture-legacy-http';
const MKDIR = 'baip-fixture-mkdir';
const GIVEN_UP = 'baip-fixture-legacy-http is no longer maintained';
const OLD_LINE = 'Versions of baip-fixture-mkdir before 1.0 are no longer supported';

const REFERENCE_LINKS = ['https://docs.npmjs.com/cli/v11/commands/npm-deprecate'];

const CHECKS = [PROJECT_COLLECTOR, DEPENDENCIES_COLLECTOR, NPM_DEPRECATIONS_COLLECTOR];

function raw(projects: RawProject | RawProject[], deprecations: RawDeprecation[] = []): RawData {
  return { ...rawData(...(Array.isArray(projects) ? projects : [projects])), deprecations };
}

function result(data: RawData, checks: CheckResult[] = CHECKS): AnalysisResult {
  return analyze(data, NOW, checks, [deprecated]);
}

/** The findings of a scan whose lookup on the registry ran. */
function run(projects: RawProject | RawProject[], deprecations: RawDeprecation[] = []): Finding[] {
  return result(raw(projects, deprecations)).findings;
}

/** A project whose root lockfile pins these packages. */
function project(packages: RawLockedPackage[], id = 'acme'): RawProject {
  return rawProject({
    id,
    dependencies: dependencies(lockfile('package-lock.json', { kept: packages.length }), {
      packages,
    }),
  });
}

/** The one finding for `baip-fixture-legacy-http@1.9.3`, pinned and deprecated as the options say. */
function httpFinding(
  locked: Parameters<typeof lockedPackage>[2] = {},
  row: Parameters<typeof deprecation>[2] = {},
): Finding {
  const findings = run(project([lockedPackage(HTTP, '1.9.3', locked)]), [
    deprecation(HTTP, '1.9.3', row),
  ]);
  expect(findings).toHaveLength(1);
  return findings[0]!;
}

describe('DEP_DEPRECATED', () => {
  it('declares the rule metadata from the spec', () => {
    expect(RULE_ID).toBe('DEP_DEPRECATED');
    expect(deprecated.rule).toMatchObject({
      id: RULE_ID,
      title: 'Deprecated dependency',
      roles: [],
      owasp: ['A03:2025'],
      helpUri: ruleHelpUri(RULE_ID),
    });
    expect(RuleMetaSchema.safeParse(deprecated.rule).success).toBe(true);
    expect(deprecated.rule.title).not.toMatch(/\.$/);
    // A title that starts with one of these is prefixed in the CSV report.
    expect(deprecated.rule.title).not.toMatch(/^[=+\-@\t\r]/);
    expect(deprecated.rule.description).toContain('npm registry');
    // The lockfiles and the lookup on the registry: without either there is nothing to say.
    expect(deprecated.requires).toEqual(['collect.dependencies', 'collect.npm-deprecations']);
  });

  it('fires for a package version of the lockfile that the registry marks as deprecated, with what the registry says', () => {
    const findings = run(
      project([
        lockedPackage(HTTP, '1.9.3', { direct: true }),
        lockedPackage('baip-fixture-server', '2.4.1', { direct: true }),
      ]),
      [deprecation(HTTP, '1.9.3', { message: GIVEN_UP, latest: '2.0.1', latestDeprecated: true })],
    );
    expect(findings).toHaveLength(1);
    const finding = findings[0]!;
    expect(finding.id).toBe(RULE_ID);
    expect(finding.severity).toBe('medium');
    expect(finding.title).toBe('Deprecated dependency');
    expect(finding.app).toEqual({
      guid: 'project:acme',
      name: 'acme',
      space: 'project',
      org: 'local',
    });
    // The keys are in this order in every report; the two inputs of the matrix come last.
    expect(Object.keys(finding.evidence)).toEqual([
      'subject',
      'package',
      'version',
      'direct',
      'scope',
      'message',
      'latest',
      'latestDeprecated',
      'lockfiles',
      'lockfileCount',
      'impact',
      'easeOfAttack',
    ]);
    expect(finding.evidence).toEqual({
      subject: 'baip-fixture-legacy-http@1.9.3',
      package: 'baip-fixture-legacy-http',
      version: '1.9.3',
      direct: true,
      scope: 'prod',
      message: GIVEN_UP,
      latest: '2.0.1',
      latestDeprecated: true,
      lockfiles: ['package-lock.json'],
      lockfileCount: 1,
      impact: 'minor',
      easeOfAttack: 'advanced',
    });
    expect(finding.location).toEqual({ file: 'package-lock.json' });
    expect(finding.references).toEqual([...REFERENCE_LINKS, owaspUrl('A03:2025')]);
    expect(finding.remediation).toMatch(/^The package was given up as a whole/);
    expect(FindingSchema.safeParse(finding).success).toBe(true);
  });

  describe('severity', () => {
    it('is medium for a direct dependency whose latest version is deprecated too: the package was given up', () => {
      const finding = httpFinding({ direct: true }, { latest: '2.0.1', latestDeprecated: true });
      expect(finding.severity).toBe('medium');
      expect(finding.evidence).toMatchObject({ impact: 'minor', easeOfAttack: 'advanced' });
      expect(criticality('minor', 'advanced')).toBe('medium');
    });

    it('is low for a direct dependency that has a newer version which is fine: an upgrade clears it', () => {
      const finding = httpFinding({ direct: true }, { latest: '2.0.1', latestDeprecated: false });
      expect(finding.severity).toBe('low');
      expect(finding.evidence).toMatchObject({ impact: 'minor', easeOfAttack: 'complex' });
      expect(criticality('minor', 'complex')).toBe('low');
    });

    it('is low for a transitive package, also when it was given up as a whole', () => {
      const givenUp = httpFinding({ direct: false }, { latest: '2.0.1', latestDeprecated: true });
      expect(givenUp.severity).toBe('low');
      expect(givenUp.evidence).toMatchObject({
        direct: false,
        latestDeprecated: true,
        impact: 'minor',
        easeOfAttack: 'complex',
      });
      const upgradable = httpFinding({ direct: false }, { latestDeprecated: false });
      expect(upgradable.severity).toBe('low');
      expect(upgradable.evidence).toMatchObject({ impact: 'minor', easeOfAttack: 'complex' });
    });

    it.each(['prod', 'dev', 'optional'] as const)(
      'does not depend on how the package is installed: %s',
      (scope) => {
        const abandoned = httpFinding({ direct: true, scope }, { latestDeprecated: true });
        expect(abandoned.severity).toBe('medium');
        expect(abandoned.evidence.scope).toBe(scope);
        expect(httpFinding({ direct: true, scope }).severity).toBe('low');
      },
    );

    it('always records the two inputs the severity was read from', () => {
      for (const direct of [true, false]) {
        for (const latestDeprecated of [true, false]) {
          const { severity, evidence } = httpFinding({ direct }, { latestDeprecated });
          expect(evidence.impact).toBe('minor');
          expect(evidence.easeOfAttack).toBe(direct && latestDeprecated ? 'advanced' : 'complex');
          expect(severity).toBe(direct && latestDeprecated ? 'medium' : 'low');
        }
      }
    });
  });

  describe('what the registry says', () => {
    it('names the latest version and whether it is deprecated as well', () => {
      const finding = httpFinding({}, { latest: '2.0.1', latestDeprecated: false });
      expect(finding.evidence).toMatchObject({ latest: '2.0.1', latestDeprecated: false });
    });

    it('reads a registry that names no latest version as a package that was given up', () => {
      // A 404 for `latest`: the lookup stores no version, and `latestDeprecated` true.
      const finding = httpFinding({ direct: true }, { latest: null, latestDeprecated: true });
      expect(finding.severity).toBe('medium');
      expect(finding.evidence).toMatchObject({ latest: null, latestDeprecated: true });
      expect(finding.remediation).toMatch(/^The package was given up as a whole/);
      expect(FindingSchema.safeParse(finding).success).toBe(true);
    });

    it('keeps a latest version that could not be stored as unknown, and judges by what was answered about it', () => {
      // `latest` was not an exact version: null, with `latestDeprecated` as the registry said.
      const finding = httpFinding({ direct: true }, { latest: null, latestDeprecated: false });
      expect(finding.severity).toBe('low');
      expect(finding.evidence).toMatchObject({ latest: null, latestDeprecated: false });
      expect(finding.remediation).toMatch(/^Move to a version that is not deprecated/);
    });

    it('reports a version that is its own latest: the newest version of a package that was given up', () => {
      const finding = httpFinding({ direct: true }, { latest: '1.9.3', latestDeprecated: true });
      expect(finding.severity).toBe('medium');
      expect(finding.evidence).toMatchObject({ version: '1.9.3', latest: '1.9.3' });
    });

    it('reports a deprecation without a message: the message is empty, never missing', () => {
      const finding = httpFinding({}, { message: '' });
      expect(finding.evidence.message).toBe('');
      expect('message' in finding.evidence).toBe(true);
      expect(FindingSchema.safeParse(finding).success).toBe(true);
    });

    it('repeats the message as the lookup stored it: cleaned and cut there, not here', () => {
      const stored = 'Use baip-fixture-http 2 instead, see https://deprecations.example.org/http';
      expect(httpFinding({}, { message: stored }).evidence.message).toBe(stored);
      // The longest a row can hold.
      const longest = 'x'.repeat(200);
      expect(
        RawDeprecationSchema.safeParse(deprecation(HTTP, '1.9.3', { message: longest })),
      ).toMatchObject({ success: true });
      expect(httpFinding({}, { message: longest }).evidence.message).toBe(longest);
    });
  });

  describe('remediation and references', () => {
    const upgrade = httpFinding({ direct: true }, { latest: '2.0.1', latestDeprecated: false });
    const replace = httpFinding({ direct: true }, { latest: '2.0.1', latestDeprecated: true });

    it('has one fixed text per case: a version to move to, or none', () => {
      expect(upgrade.remediation).not.toBe(replace.remediation);
      expect(upgrade.remediation).toContain('Move to a version that is not deprecated');
      expect(upgrade.remediation).toContain('the latest one is not');
      expect(replace.remediation).toContain('given up as a whole: replace it');
      // The text follows what the registry says, not who lists the package.
      expect(httpFinding({ direct: false }, { latestDeprecated: false }).remediation).toBe(
        upgrade.remediation,
      );
      expect(httpFinding({ direct: false }, { latestDeprecated: true }).remediation).toBe(
        replace.remediation,
      );
    });

    it('says in every case how to find a transitive package and what to change for it', () => {
      for (const { remediation } of [upgrade, replace]) {
        expect(remediation).toContain('`npm ls <package>`');
        expect(remediation).toContain('For a transitive package');
        expect(remediation).toContain('the direct dependency that requires it');
        // Where the maintainers say what to take instead.
        expect(remediation).toContain('`message`');
      }
      expect(upgrade.remediation).toContain('upgrade the direct dependency that requires it');
      expect(replace.remediation).toContain('upgrade or replace the direct dependency');
    });

    it('keeps the texts short: a project can have very many deprecated packages', () => {
      // 20,000 findings of this rule must fit into a snapshot next to those about the same
      // packages' vulnerabilities (snapshotCapacity.test.ts).
      for (const { remediation } of [upgrade, replace]) {
        expect(remediation.length).toBeLessThan(220);
      }
      // What a deprecation means is said once per report, in the description of the rule.
      expect(deprecated.rule.description).toContain('gets no more fixes');
    });

    it('is not built from the package: no name, no version, no message, no path under node_modules', () => {
      const other = run(
        project([
          lockedPackage('@baip-fixture/odata', '3.1.0', {
            direct: true,
            lockfiles: ['node_modules/.package-lock.json'],
          }),
        ]),
        [deprecation('@baip-fixture/odata', '3.1.0', { message: OLD_LINE, latest: '4.0.2' })],
      )[0]!;
      expect(other.remediation).toBe(upgrade.remediation);
      expect(other.title).toBe(upgrade.title);
      for (const { remediation } of [upgrade, replace, other]) {
        expect(remediation).not.toContain('node_modules');
        expect(remediation).not.toMatch(/baip-fixture|1\.9\.|2\.0\.1|4\.0\.2|no longer supported/);
      }
    });

    it('links the npm documentation on deprecation, and OWASP A03:2025 last', () => {
      for (const finding of [upgrade, replace]) {
        expect(finding.references).toEqual([...REFERENCE_LINKS, owaspUrl('A03:2025')]);
        for (const reference of finding.references) expect(() => new URL(reference)).not.toThrow();
      }
      // An address in the message is evidence, not a reference of the finding.
      const linked = httpFinding({}, { message: 'see https://deprecations.example.org/http' });
      expect(linked.references).toEqual(upgrade.references);
    });

    it('gives every finding a list of its own', () => {
      const [first, second] = run(
        [
          project([lockedPackage(HTTP, '1.9.3')], 'one'),
          project([lockedPackage(HTTP, '1.9.3')], 'two'),
        ],
        [deprecation(HTTP, '1.9.3')],
      );
      first!.references.push('changed');
      (first!.evidence.lockfiles as string[]).push('changed');
      expect(second!.references).toHaveLength(2);
      expect(second!.evidence.lockfiles).toEqual(['package-lock.json']);
    });
  });

  describe('keeps a finding small', () => {
    it('names five lockfiles of the package, sorted, next to the number the record holds', () => {
      const paths = ['z', 'c', 'a', 'f', 'b', 'e', 'd'].map((dir) => `${dir}/package-lock.json`);
      const finding = httpFinding({ lockfiles: paths });
      expect(finding.evidence).toMatchObject({
        lockfiles: ['a', 'b', 'c', 'd', 'e'].map((dir) => `${dir}/package-lock.json`),
        lockfileCount: 7,
      });
      expect(finding.location).toEqual({ file: 'a/package-lock.json' });
    });

    it('stays within what a snapshot holds for the largest package the tables can describe', () => {
      // The longest name, version and message a row holds, and 20 lockfiles.
      const name = `@${'s'.repeat(100)}/${'n'.repeat(112)}`;
      const version = `1.0.0-${'p'.repeat(58)}`;
      expect(name).toHaveLength(214);
      expect(version).toHaveLength(64);
      const row = deprecation(name, version, {
        message: 'm'.repeat(200),
        latest: version,
        latestDeprecated: true,
      });
      expect(RawDeprecationSchema.safeParse(row).success).toBe(true);
      const finding = run(
        project([
          lockedPackage(name, version, {
            direct: true,
            lockfiles: Array.from({ length: 20 }, (_, i) => `m${i}/package-lock.json`),
          }),
        ]),
        [row],
      )[0]!;
      expect(finding.evidence).toMatchObject({ lockfileCount: 20 });
      expect(finding.evidence.lockfiles).toHaveLength(5);
      expect(finding.references).toHaveLength(2);
      expect(FindingSchema.safeParse(finding).success).toBe(true);
      expect(JSON.stringify(finding).length).toBeLessThan(2_000);
    });

    it('reads the table once, however many projects hold a package', () => {
      // 20,000 deprecated versions, 100 of them in every one of 500 projects.
      const names = Array.from({ length: 20_000 }, (_, i) => `baip-bulk-${i}`);
      const packages = names.slice(0, 100).map((name) => lockedPackage(name, '1.0.0'));
      const data = raw(
        Array.from({ length: 500 }, (_, i) => project(packages, `app-${i}`)),
        names.map((name) => deprecation(name, '1.0.0', { message: OLD_LINE })),
      );
      const started = performance.now();
      const findings = result(data).findings;
      const elapsed = performance.now() - started;
      expect(findings).toHaveLength(50_000);
      expect(findings.every((finding) => finding.id === RULE_ID)).toBe(true);
      expect(new Set(findings.map((finding) => finding.app.guid)).size).toBe(500);
      expect(elapsed).toBeLessThan(3_000);
    }, 30_000);
  });

  describe('location', () => {
    const located = (lockfiles: string[]): Finding => httpFinding({ lockfiles });

    it('is the first lockfile of the package, by path', () => {
      expect(located(['srv/package-lock.json', 'app/npm-shrinkwrap.json']).location).toEqual({
        file: 'app/npm-shrinkwrap.json',
      });
      expect(located(['package-lock.json']).location).toEqual({ file: 'package-lock.json' });
    });

    it('is left out for the lockfile of the installed tree: a finding never points into node_modules', () => {
      const hidden = located(['node_modules/.package-lock.json']);
      expect('location' in hidden).toBe(false);
      // The evidence still says where the installed version was read.
      expect(hidden.evidence).toMatchObject({
        lockfiles: ['node_modules/.package-lock.json'],
        lockfileCount: 1,
      });
      expect(FindingSchema.safeParse(hidden).success).toBe(true);
      // Also when it is the first of several, or lies deeper.
      const first = located(['srv/package-lock.json', 'node_modules/.package-lock.json']);
      expect('location' in first).toBe(false);
      expect(first.evidence.lockfiles).toEqual([
        'node_modules/.package-lock.json',
        'srv/package-lock.json',
      ]);
      expect('location' in located(['app/node_modules/.package-lock.json'])).toBe(false);
    });

    it('points at a lockfile of the app when one comes before the installed tree', () => {
      const finding = located(['node_modules/.package-lock.json', 'app/package-lock.json']);
      expect(finding.location).toEqual({ file: 'app/package-lock.json' });
    });

    it('is left out for a package record that names no lockfile', () => {
      const finding = located([]);
      expect('location' in finding).toBe(false);
      expect(finding.evidence).toMatchObject({ lockfiles: [], lockfileCount: 0 });
    });
  });

  describe('does not fire', () => {
    const table = [deprecation(HTTP, '1.9.3', { message: GIVEN_UP })];
    const none = (value: RawProject, rows: RawDeprecation[] = table) =>
      expect(run(value, rows)).toEqual([]);

    it('for a package the registry does not mark as deprecated', () => {
      none(project([lockedPackage('baip-fixture-server', '2.4.1')]));
    });

    it('for another version of a package that has a deprecated one', () => {
      none(project([lockedPackage(HTTP, '1.9.4'), lockedPackage(HTTP, '2.0.1')]));
      // Build metadata is part of the version a lockfile names, and of the row the lookup stores.
      none(project([lockedPackage(HTTP, '1.9.3+build.7')]));
    });

    it('for another package of the same version', () => {
      none(project([lockedPackage('baip-fixture-legacy-http-client', '1.9.3')]));
      // The scope is part of the name.
      none(project([lockedPackage(`@baip-fixture/${HTTP}`, '1.9.3')]));
    });

    it('when the lookup found nothing', () => {
      none(project([lockedPackage(HTTP, '1.9.3')]), []);
    });

    it('for a project without lockfile packages', () => {
      none(project([]));
      none(rawProject());
    });

    it('for a project record written before lockfiles were read', () => {
      none(rawProject({ dependencies: null }));
    });

    it('for a deprecated package that no project of the scan holds', () => {
      expect(run([], table)).toEqual([]);
    });

    it('for a name the root package.json lists and no lockfile pins', () => {
      none(
        rawProject({
          packageJson: {
            present: true,
            name: 'acme',
            dependencies: [{ name: HTTP, range: '1.9.3' }],
            devDependencies: [{ name: HTTP, range: '1.9.3' }],
            nodeEngine: null,
          },
        }),
      );
    });

    it('for what the other source of the lookup found: a vulnerable package is not a deprecated one', () => {
      const data: RawData = {
        ...raw(project([lockedPackage(MKDIR, '0.5.1')])),
        advisories: [advisory('GHSA-fake-0004-baip', { label: 'LOW' })],
        vulnerablePackages: [vulnerablePackage(MKDIR, '0.5.1', { 'GHSA-fake-0004-baip': [] })],
      };
      expect(result(data).findings).toEqual([]);
    });
  });

  describe('with several projects', () => {
    const table = [
      deprecation(HTTP, '1.9.3', { message: GIVEN_UP, latest: '2.0.1', latestDeprecated: true }),
      deprecation(MKDIR, '0.5.1', { message: OLD_LINE, latest: '1.0.4' }),
    ];

    it('raises one finding per project that holds the package, each with its own facts', () => {
      const findings = run(
        [
          rawProject({
            id: 'acme-srv',
            dependencies: dependencies(lockfile('node_modules/.package-lock.json'), {
              packages: [
                lockedPackage(HTTP, '1.9.3', { lockfiles: ['node_modules/.package-lock.json'] }),
                lockedPackage(MKDIR, '0.5.1', { direct: true }),
              ],
            }),
          }),
          project(
            [
              lockedPackage(HTTP, '1.9.3', { direct: true, scope: 'dev' }),
              lockedPackage(HTTP, '2.0.0'),
            ],
            'acme-ui',
          ),
          project([lockedPackage('baip-fixture-router', '1.0.0')], 'acme-router'),
        ],
        table,
      );
      expect(
        findings.map((f) => [
          f.app.name,
          f.evidence.subject,
          f.severity,
          f.evidence.direct,
          f.evidence.scope,
          f.location?.file,
        ]),
      ).toEqual([
        // The same version is given up for both apps; only the one that lists it itself is medium.
        ['acme-ui', 'baip-fixture-legacy-http@1.9.3', 'medium', true, 'dev', 'package-lock.json'],
        // Within one app a finding with a location comes before one without.
        ['acme-srv', 'baip-fixture-mkdir@0.5.1', 'low', true, 'prod', 'package-lock.json'],
        ['acme-srv', 'baip-fixture-legacy-http@1.9.3', 'low', false, 'prod', undefined],
      ]);
    });

    it('raises one finding per version when a project holds two deprecated versions of a package', () => {
      const findings = run(project([lockedPackage(HTTP, '1.9.3'), lockedPackage(HTTP, '1.8.0')]), [
        ...table,
        deprecation(HTTP, '1.8.0', {
          message: 'An older text',
          latest: '2.0.1',
          latestDeprecated: true,
        }),
      ]);
      expect(findings.map((f) => [f.evidence.subject, f.evidence.message])).toEqual([
        ['baip-fixture-legacy-http@1.8.0', 'An older text'],
        ['baip-fixture-legacy-http@1.9.3', GIVEN_UP],
      ]);
    });

    it('gives a deployed app the finding of a folder: the rule does not read where a project came from', () => {
      const packages = [lockedPackage(HTTP, '1.9.3', { direct: true })];
      const folder = run(project(packages), table);
      const deployed = run(
        { ...project(packages), deployment: { app: 'acme-srv', mta: null } },
        table,
      );
      expect(deployed).toEqual(folder);
      expect(folder).toHaveLength(1);
    });
  });

  describe('whatever the order and however often a row is listed', () => {
    const table = [
      deprecation(HTTP, '1.9.3', { message: GIVEN_UP, latest: '2.0.1', latestDeprecated: true }),
      deprecation(MKDIR, '0.5.1', { message: OLD_LINE, latest: '1.0.4' }),
      deprecation('@baip-fixture/odata', '3.1.0', { latest: '4.0.2' }),
    ];
    const packages = [
      lockedPackage(MKDIR, '0.5.1', { scope: 'dev' }),
      lockedPackage(HTTP, '1.9.3', {
        direct: true,
        lockfiles: ['srv/package-lock.json', 'package-lock.json'],
      }),
      lockedPackage('@baip-fixture/odata', '3.1.0', { direct: true }),
    ];
    const expected = run([project(packages, 'one'), project(packages, 'two')], table);

    it('yields the same findings in the same order', () => {
      // Report order: worst first, then by project, then by package.
      expect(expected.map((f) => [f.severity, f.app.name, f.evidence.subject])).toEqual([
        ['medium', 'one', 'baip-fixture-legacy-http@1.9.3'],
        ['medium', 'two', 'baip-fixture-legacy-http@1.9.3'],
        ['low', 'one', '@baip-fixture/odata@3.1.0'],
        ['low', 'one', 'baip-fixture-mkdir@0.5.1'],
        ['low', 'two', '@baip-fixture/odata@3.1.0'],
        ['low', 'two', 'baip-fixture-mkdir@0.5.1'],
      ]);
      const reversed = run(
        [project([...packages].reverse(), 'two'), project([...packages].reverse(), 'one')],
        [...table].reverse(),
      );
      expect(reversed).toEqual(expected);
    });

    it('reads a package version the project lists twice as one: direct when one is, the wider scope, every lockfile', () => {
      const twice = [
        lockedPackage(HTTP, '1.9.3', { scope: 'dev', lockfiles: ['z/package-lock.json'] }),
        lockedPackage(HTTP, '1.9.3', {
          direct: true,
          scope: 'optional',
          lockfiles: ['a/package-lock.json', 'z/package-lock.json'],
        }),
      ];
      const findings = run(project(twice), table);
      expect(findings).toHaveLength(1);
      // Direct in one of the two records: the package that was given up is medium.
      expect(findings[0]!.severity).toBe('medium');
      expect(findings[0]!.evidence).toMatchObject({
        direct: true,
        scope: 'optional',
        lockfiles: ['a/package-lock.json', 'z/package-lock.json'],
        lockfileCount: 2,
      });
      expect(findings[0]!.location).toEqual({ file: 'a/package-lock.json' });
      expect(run(project([...twice].reverse()), table)).toEqual(findings);
      // `prod` is the widest of the three.
      const prod = [...twice, lockedPackage(HTTP, '1.9.3', { lockfiles: [] })];
      expect(run(project(prod), table)[0]!.evidence.scope).toBe('prod');
    });

    it('reads a version the table lists twice once: the row that says the package was given up, whichever comes first', () => {
      const milder = deprecation(HTTP, '1.9.3', { message: 'Another text', latest: '2.0.1' });
      const twice = [...table, milder];
      const findings = run(project(packages), twice);
      expect(findings).toHaveLength(3);
      const http = findings.find((f) => f.evidence.package === HTTP)!;
      expect(http.severity).toBe('medium');
      expect(http.evidence).toMatchObject({ message: GIVEN_UP, latestDeprecated: true });
      expect(run(project(packages), [...twice].reverse())).toEqual(findings);
      // Two rows that agree on that: one of them, the same either way.
      const same = [
        ...table,
        deprecation(MKDIR, '0.5.1', { message: 'Another text', latest: '1.0.5' }),
      ];
      const first = run(project(packages), same);
      expect(run(project(packages), [...same].reverse())).toEqual(first);
      expect(first.find((f) => f.evidence.package === MKDIR)!.evidence).toMatchObject({
        message: 'Another text',
        latest: '1.0.5',
      });
    });

    it('is deterministic: twice on the same data, and once on a copy', () => {
      const data = raw([project(packages, 'one'), project(packages, 'two')], table);
      const first = result(data).findings;
      expect(first).toEqual(expected);
      expect(result(data).findings).toEqual(first);
      expect(result(structuredClone(data)).findings).toEqual(first);
      // The data is read, never changed.
      expect(data).toEqual(raw([project(packages, 'one'), project(packages, 'two')], table));
    });
  });

  describe('as a check of the scan', () => {
    const data = raw(project([lockedPackage(HTTP, '1.9.3')]), [
      deprecation(HTTP, '1.9.3', { message: GIVEN_UP }),
    ]);
    const checksOf = (checks: CheckResult[]) =>
      result(data, checks).ruleChecks.map((c) => [c.id, c.status, c.reasonCode, c.reason]);

    it('ran when the lockfiles were read and the lookup was made', () => {
      const ran = result(data);
      expect(ran.ruleChecks).toEqual([
        { id: `rule.${RULE_ID}`, title: 'Deprecated dependency', roles: [], status: 'ran' },
      ]);
      expect(ran.findings).toHaveLength(1);
    });

    it('emits nothing and records dependency_skipped when the lookup could not be made', () => {
      const skipped = result(data, [
        PROJECT_COLLECTOR,
        DEPENDENCIES_COLLECTOR,
        NPM_DEPRECATIONS_COLLECTOR_SKIPPED,
      ]);
      // The table is not read: a lookup that failed stored nothing, and "no finding" must not follow from it.
      expect(skipped.findings).toEqual([]);
      expect(skipped.ruleChecks.map((c) => [c.id, c.status, c.reasonCode, c.reason])).toEqual([
        [
          `rule.${RULE_ID}`,
          'skipped',
          'dependency_skipped',
          'needs collect.npm-deprecations, which did not run',
        ],
      ]);
    });

    it('is skipped in the same way when the lookup was turned off', () => {
      expect(
        checksOf([
          PROJECT_COLLECTOR,
          DEPENDENCIES_COLLECTOR,
          {
            ...NPM_DEPRECATIONS_COLLECTOR,
            status: 'skipped',
            reasonCode: 'disabled',
            reason: 'turned off with --no-dependency-check',
          },
        ]),
      ).toEqual([
        [
          `rule.${RULE_ID}`,
          'skipped',
          'dependency_skipped',
          'needs collect.npm-deprecations, which did not run',
        ],
      ]);
    });

    it('names both checks when the lockfiles were not read either', () => {
      expect(
        checksOf([
          PROJECT_COLLECTOR_SKIPPED,
          DEPENDENCIES_COLLECTOR_SKIPPED,
          { ...NPM_DEPRECATIONS_COLLECTOR_SKIPPED, reasonCode: 'dependency_skipped' },
        ]),
      ).toEqual([
        [
          `rule.${RULE_ID}`,
          'skipped',
          'dependency_skipped',
          'needs collect.dependencies, collect.npm-deprecations, which did not run',
        ],
      ]);
      expect(
        checksOf([PROJECT_COLLECTOR, DEPENDENCIES_COLLECTOR_SKIPPED, NPM_DEPRECATIONS_COLLECTOR]),
      ).toEqual([
        [
          `rule.${RULE_ID}`,
          'skipped',
          'dependency_skipped',
          'needs collect.dependencies, which did not run',
        ],
      ]);
    });

    it('does not depend on the other source of the lookup: OSV.dev out of reach changes nothing', () => {
      const withOsvDown = result(data, [...CHECKS, OSV_COLLECTOR_SKIPPED]);
      expect(withOsvDown.findings).toEqual(result(data).findings);
      expect(withOsvDown.ruleChecks.map((c) => c.status)).toEqual(['ran']);
      expect(result(data, [...CHECKS, OSV_COLLECTOR]).findings).toEqual(result(data).findings);
    });

    it('is not a check of a scan without that lookup, or of one that did not read lockfiles', () => {
      // A snapshot written before the registry was asked, or a scan that was handed no lookup.
      const before = result(data, [PROJECT_COLLECTOR, DEPENDENCIES_COLLECTOR]);
      expect(before.findings).toEqual([]);
      expect(before.ruleChecks).toEqual([]);
      // A snapshot of the time when only OSV.dev was asked.
      expect(
        result(data, [PROJECT_COLLECTOR, DEPENDENCIES_COLLECTOR, OSV_COLLECTOR]).ruleChecks,
      ).toEqual([]);
      // An older snapshot still: no lockfiles either.
      expect(result(data, [PROJECT_COLLECTOR]).ruleChecks).toEqual([]);
      expect(result(data, [PROJECT_COLLECTOR, NPM_DEPRECATIONS_COLLECTOR]).ruleChecks).toEqual([]);
      // A Cloud Foundry scan has neither.
      expect(result(data, []).ruleChecks).toEqual([]);
    });
  });

  it('copies nothing from the project but the deprecated package and its lockfile paths', () => {
    const poisoned = poisonedProject({
      dependencies: dependencies(
        POISON.slice(0, 50).map((value) => lockfile(value, { notKept: { otherRegistry: 3 } })),
        {
          packages: [
            lockedPackage(HTTP, '1.9.3', { direct: true }),
            // Packages that are not deprecated: none of them is named.
            ...POISON.slice(0, 40).map((value) =>
              lockedPackage(value, '1.0.0', { lockfiles: [value] }),
            ),
          ],
          lockfilesNotRead: 3,
        },
      ),
    });
    const data: RawData = {
      ...raw(poisoned, [
        deprecation(HTTP, '1.9.3', { message: GIVEN_UP, latest: '2.0.1', latestDeprecated: true }),
        // Deprecated versions of packages the project does not hold.
        ...POISON.slice(0, 20).map((value, i) =>
          deprecation(`poison-package-${i}`, '1.0.0', { message: value }),
        ),
      ]),
      // What the other source found is not read by this rule.
      advisories: POISON.slice(0, 20).map((value, i) =>
        advisory(`GHSA-poison-${i}`, { summary: value }),
      ),
      vulnerablePackages: [vulnerablePackage(HTTP, '1.9.3', { 'GHSA-poison-0': [] })],
    };
    const findings = result(data).findings;
    expect(findings).toHaveLength(1);
    expectNoValueLeak(findings, [...POISON, 'poison']);
    expect(findings[0]!.evidence).toEqual({
      subject: 'baip-fixture-legacy-http@1.9.3',
      package: 'baip-fixture-legacy-http',
      version: '1.9.3',
      direct: true,
      scope: 'prod',
      message: GIVEN_UP,
      latest: '2.0.1',
      latestDeprecated: true,
      lockfiles: ['package-lock.json'],
      lockfileCount: 1,
      impact: 'minor',
      easeOfAttack: 'advanced',
    });
  });

  it('holds strings, numbers, booleans, null and lists of strings in its evidence, and nothing else', () => {
    for (const finding of [
      httpFinding({ direct: true }, { message: GIVEN_UP, latest: '2.0.1', latestDeprecated: true }),
      httpFinding({}, { latest: null, latestDeprecated: true }),
    ]) {
      for (const [key, value] of Object.entries(finding.evidence)) {
        const plain =
          value === null ||
          ['string', 'number', 'boolean'].includes(typeof value) ||
          (Array.isArray(value) && value.every((item) => typeof item === 'string'));
        expect(plain, key).toBe(true);
      }
    }
  });
});
