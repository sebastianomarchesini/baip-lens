import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { describe, expect, it } from 'vitest';
import { CSV_BOM, renderAppsCsv, renderFindingsCsv, csvCell } from '../../src/reporters/csv.js';
import { DATA_PLACEHOLDER, renderHtml, scriptSafeJson } from '../../src/reporters/html.js';
import { parseFormats } from '../../src/reporters/index.js';
import { toReportData } from '../../src/reporters/reportData.js';
import { renderSarif } from '../../src/reporters/sarif.js';
import { scan } from '../../src/scan.js';
import { scanProject } from '../../src/project.js';
import { packagesToLookUp } from '../../src/dependencyCheck.js';
import { type Analyzer, ruleHelpUri } from '../../src/analyzers/types.js';
import { analyze, reanalyze } from '../../src/analyzers/index.js';
import { projectFinding } from '../../src/analyzers/project/support.js';
import type { Finding } from '../../src/model/finding.js';
import {
  DEFAULT_SNAPSHOT_OPTIONS,
  SNAPSHOT_SCHEMA_VERSION,
  type Snapshot,
  SnapshotSchema,
} from '../../src/model/snapshot.js';
import { ACME, acmeFetch } from '../support/acme.js';
import { NOW, PROJECT_COLLECTOR, rawData, rawProject } from '../support/project.js';
import { materializeFixture } from '../support/projectFixture.js';

async function acmeReport() {
  const snapshot = await scan({
    apiUrl: ACME.api,
    org: ACME.org,
    deep: false,
    probeRoutes: true,
    concurrency: 5,
    env: { BAIP_LENS_ACCESS_TOKEN: ACME.token },
    fetch: acmeFetch().fetch,
    now: () => ACME.now,
  });
  return toReportData(snapshot);
}

/** The summary of the report data as the JSON report writes it. */
const renderJsonSummary = (data: ReturnType<typeof toReportData>): string =>
  JSON.stringify(data.summary);

/** A project report with two findings of one rule at two locations. */
function projectReport() {
  const rule: Analyzer = {
    rule: {
      id: 'TEST_RULE',
      title: 'Test rule',
      description: 'A rule for the reporter tests.',
      roles: [],
      owasp: ['A01:2025', 'A07:2025'],
      helpUri: ruleHelpUri('TEST_RULE'),
    },
    requires: ['collect.project'],
    analyze(context) {
      return context.raw.projects.flatMap((project) => [
        projectFinding(context, project, {
          id: 'TEST_RULE',
          title: 'First',
          subject: 'AdminService',
          severity: 'high',
          location: { file: 'srv/services.cds', line: 3 },
          remediation: 'Restrict it.',
          references: [],
        }),
        projectFinding(context, project, {
          id: 'TEST_RULE',
          title: 'Second',
          subject: 'ProcessorService',
          severity: 'high',
          location: { file: 'srv/services.cds' },
          remediation: 'Restrict it.',
          references: [],
        }),
      ]);
    },
  };
  const raw = rawData(rawProject({ id: 'acme-incidents' }));
  const analysis = analyze(raw, NOW, [PROJECT_COLLECTOR], [rule]);
  const snapshot: Snapshot = {
    schemaVersion: SNAPSHOT_SCHEMA_VERSION,
    tool: { name: 'baip-lens', version: '0.0.0' },
    scannedAt: NOW,
    scope: { orgs: [], projects: ['acme-incidents'] },
    options: { ...DEFAULT_SNAPSHOT_OPTIONS },
    checks: [PROJECT_COLLECTOR, ...analysis.ruleChecks],
    raw,
    apps: analysis.apps,
    findings: analysis.findings,
  };
  return { ...toReportData(snapshot), rules: [rule.rule] };
}

describe('csvCell', () => {
  it('quotes separators, quotes and newlines', () => {
    expect(csvCell('a,b')).toBe('"a,b"');
    expect(csvCell('say "hi"')).toBe('"say ""hi"""');
    expect(csvCell('two\nlines')).toBe('"two\nlines"');
  });

  it.each(['=cmd()', '+1', '-1', '@SUM(A1)', '\tx', '\rx'])(
    'neutralizes formula-like cell %j',
    (value) => {
      expect(csvCell(value).replace(/^"/, '').startsWith("'")).toBe(true);
    },
  );

  it('renders objects as JSON and nulls as empty', () => {
    expect(csvCell({ a: 1 })).toBe('"{""a"":1}"');
    expect(csvCell(null)).toBe('');
    expect(csvCell(3)).toBe('3');
  });
});

describe('CSV reports', () => {
  it('writes one row per finding and per app', async () => {
    const data = await acmeReport();
    const findings = renderFindingsCsv(data).slice(CSV_BOM.length).trimEnd().split('\r\n');
    expect(findings[0]).toBe(
      'rule_id,severity,title,org,space,app,app_guid,remediation,references,evidence,owasp,file,line',
    );
    expect(findings).toHaveLength(1 + data.findings.length);
    expect(findings[1]?.endsWith(',A03:2025,,')).toBe(true);
    const apps = renderAppsCsv(data).slice(CSV_BOM.length).trimEnd().split('\r\n');
    expect(apps).toHaveLength(1 + 8);
    expect(
      apps[0]?.endsWith(
        ',info,kind,usage,usage_signal,usage_confidence,usage_reason,usage_last_request_at',
      ),
    ).toBe(true);
    // Highest risk first: legacy-reporting, stopped since 2024, so APP_IDLE reports it too.
    expect(apps[1]?.endsWith(',app,idle,stopped,high,,')).toBe(true);
    const idle = apps.find((row) => row.includes(',custom-bp-app,'));
    expect(idle?.endsWith(',app,idle,no_route,high,,')).toBe(true);
    const active = apps.find((row) => row.includes(',orders-srv,'));
    expect(active?.endsWith(',app,active,,,,2026-09-28T23:50:00.000Z')).toBe(true);
    // Unknown and not judged keep their reason, so a spreadsheet never reads them as "no finding".
    const unknown = apps.find((row) => row.includes(',docs-static,'));
    expect(unknown?.endsWith(',app,unknown,,,window_too_short,')).toBe(true);
    const worker = apps.find((row) => row.includes(',docker-worker,'));
    expect(worker?.endsWith(',app,not_assessed,,,worker_health_check,')).toBe(true);
  });

  it('writes OWASP tags, file and line for project findings, and empty CF columns', () => {
    const data = projectReport();
    const findings = renderFindingsCsv(data).slice(CSV_BOM.length).trimEnd().split('\r\n');
    expect(findings[1]?.endsWith(',A01:2025 A07:2025,srv/services.cds,3')).toBe(true);
    expect(findings[2]?.endsWith(',A01:2025 A07:2025,srv/services.cds,')).toBe(true);
    const apps = renderAppsCsv(data).slice(CSV_BOM.length).trimEnd().split('\r\n');
    expect(apps[1]).toBe(
      'local,project,acme-incidents,project:acme-incidents,,unknown,,,,50,high,0,2,0,0,0,project,,,,,',
    );
  });

  it('starts with a UTF-8 byte-order mark so that Excel reads non-ASCII names', async () => {
    const data = await acmeReport();
    for (const text of [renderFindingsCsv(data), renderAppsCsv(data)]) {
      expect(text.startsWith(CSV_BOM)).toBe(true);
      expect([...Buffer.from(text, 'utf8').subarray(0, 3)]).toEqual([0xef, 0xbb, 0xbf]);
      expect(text.indexOf(CSV_BOM, 1)).toBe(-1);
    }
  });

  it('drops control characters from cells but keeps tabs and line breaks quoted', () => {
    expect(csvCell('a\x00b\x07c\x7fd')).toBe('abcd');
    expect(csvCell('two\nlines')).toBe('"two\nlines"');
    expect(csvCell('\x1b[31mred')).toBe('[31mred');
  });
});

describe('SARIF report', () => {
  it('is a SARIF 2.1.0 log with rules and located results', async () => {
    const data = await acmeReport();
    const sarif = JSON.parse(renderSarif(data)) as {
      version: string;
      runs: {
        tool: { driver: { name: string; rules: { id: string }[] } };
        results: {
          ruleId: string;
          ruleIndex: number;
          level: string;
          locations: { physicalLocation: { artifactLocation: { uri: string } } }[];
          properties: Record<string, unknown>;
          partialFingerprints: Record<string, string>;
        }[];
      }[];
    };
    expect(sarif.version).toBe('2.1.0');
    const run = sarif.runs[0];
    expect(run?.tool.driver.name).toBe('baip-lens');
    expect(run?.tool.driver.rules.map((r) => r.id)).toContain('APP_NO_RECENT_DEPLOY');
    const legacy = run?.results.find((r) =>
      r.locations[0]?.physicalLocation.artifactLocation.uri.endsWith('/legacy-reporting'),
    );
    expect(legacy).toMatchObject({
      ruleId: 'APP_NO_RECENT_DEPLOY',
      ruleIndex: 0,
      level: 'warning',
      properties: { 'security-severity': '5.5', severity: 'medium' },
    });
    expect(legacy?.locations[0]?.physicalLocation.artifactLocation.uri).toBe(
      'cf/acme-prod/prod/legacy-reporting',
    );
    expect(legacy?.partialFingerprints['baipLensFinding/v1']).toMatch(/^[0-9a-f]{64}$/);
  });

  it('keeps the 0.1 fingerprint for CF findings and tags rules with their OWASP categories', async () => {
    const data = await acmeReport();
    const sarif = JSON.parse(renderSarif(data)) as {
      runs: {
        tool: { driver: { rules: { id: string; properties: { tags: string[] } }[] } };
        results: { properties: { appGuid: string }; partialFingerprints: Record<string, string> }[];
      }[];
    };
    const run = sarif.runs[0]!;
    const result = run.results[0]!;
    const expected = createHash('sha256')
      .update(`APP_NO_RECENT_DEPLOY:${result.properties.appGuid}`)
      .digest('hex');
    expect(result.partialFingerprints).toEqual({
      'baipLensFinding/v1': expected,
      primaryLocationLineHash: expected,
    });
    expect(run.tool.driver.rules[0]?.properties.tags).toEqual([
      'cloud-foundry',
      'btp',
      'owasp/A03:2025',
    ]);
  });

  it('locates project findings by relative file with a base id and gives each a distinct fingerprint', () => {
    const data = projectReport();
    const text = renderSarif(data);
    const sarif = JSON.parse(text) as {
      runs: {
        results: {
          locations: { physicalLocation: Record<string, unknown> }[];
          partialFingerprints: Record<string, string>;
        }[];
      }[];
    };
    const [first, second] = sarif.runs[0]!.results;
    expect(first?.locations[0]?.physicalLocation).toEqual({
      artifactLocation: { uri: 'srv/services.cds', uriBaseId: 'PROJECTROOT' },
      region: { startLine: 3 },
    });
    expect(second?.locations[0]?.physicalLocation).toEqual({
      artifactLocation: { uri: 'srv/services.cds', uriBaseId: 'PROJECTROOT' },
    });
    expect(first?.partialFingerprints['baipLensFinding/v1']).not.toBe(
      second?.partialFingerprints['baipLensFinding/v1'],
    );
    expect(first?.partialFingerprints['baipLensFinding/v1']).toBe(
      createHash('sha256')
        .update('TEST_RULE:project:acme-incidents:srv/services.cds:AdminService')
        .digest('hex'),
    );
    for (const forbidden of [
      'workingDirectory',
      'originalUriBaseIds',
      'file://',
      '/home/',
      '/Users/',
      'C:\\\\',
    ]) {
      expect(text, forbidden).not.toContain(forbidden);
    }
  });

  it('uses a project pseudo-path when a project finding has no file', async () => {
    // A materialized fixture, not process.cwd(): the test must not depend on the
    // working directory vitest runs from, nor on whatever lies in the package tree.
    const fixture = await materializeFixture('clean-cap');
    let snapshot: Snapshot;
    try {
      snapshot = await scanProject({ path: fixture.root, now: () => new Date(NOW) });
    } finally {
      await fixture.cleanup();
    }
    const data = toReportData(snapshot);
    data.findings.push({
      id: 'TEST_RULE',
      severity: 'low',
      title: 'No file',
      app: data.apps[0]!,
      evidence: { subject: 'x' },
      remediation: '',
      references: [],
    });
    const sarif = JSON.parse(renderSarif(data)) as {
      runs: {
        results: {
          ruleId: string;
          locations: { physicalLocation: { artifactLocation: { uri: string } } }[];
        }[];
      }[];
    };
    // The real collector names the project after package.json (clean-cap), not the
    // temporary folder it was materialized into.
    expect(snapshot.scope.projects).toEqual(['clean-cap']);
    const result = sarif.runs[0]?.results.find((r) => r.ruleId === 'TEST_RULE');
    expect(result?.locations[0]?.physicalLocation.artifactLocation.uri).toBe('project/clean-cap');
  });
});

/*
 * All findings of a rule share its title, and the two rules that report one
 * package version each often share the remediation too: a list of alerts
 * read the same line for every package. Their message names the package.
 */
describe('the message of a SARIF result', () => {
  interface Result {
    ruleId: string;
    message: { text: string };
    partialFingerprints: Record<string, string>;
    properties: { evidence: Record<string, unknown> };
  }

  const APP = {
    guid: 'project:acme-incidents',
    name: 'acme-incidents',
    space: 'project',
    org: 'local',
  };
  const AS_BEFORE = '(local/project/acme-incidents). Upgrade it.';

  function finding(id: string, title: string, evidence: Record<string, unknown>): Finding {
    return {
      id,
      severity: 'high',
      title,
      app: APP,
      evidence,
      location: { file: 'package-lock.json' },
      remediation: 'Upgrade it.',
      references: [],
    };
  }

  function resultsOf(findings: Finding[]): Result[] {
    const data = { ...projectReport(), findings };
    return (JSON.parse(renderSarif(data)) as { runs: { results: Result[] }[] }).runs[0]!.results;
  }

  const sha256 = (input: string): string => createHash('sha256').update(input).digest('hex');

  it.each([
    [
      'DEP_KNOWN_CVE',
      'Dependency with a known vulnerability',
      'baip-fixture-merge',
      '4.17.20',
      `baip-fixture-merge@4.17.20: Dependency with a known vulnerability ${AS_BEFORE}`,
    ],
    [
      'DEP_DEPRECATED',
      'Deprecated dependency',
      '@baip-fixture/odata',
      '3.1.0',
      `@baip-fixture/odata@3.1.0: Deprecated dependency ${AS_BEFORE}`,
    ],
    [
      'DEP_KNOWN_CVE',
      'Dependency with a known vulnerability',
      'baip-fixture-queue',
      '5.0.2-rc.1+build.7',
      `baip-fixture-queue@5.0.2-rc.1+build.7: Dependency with a known vulnerability ${AS_BEFORE}`,
    ],
  ])('begins with the package and its version for %s', (id, title, name, version, text) => {
    const subject = `${name}@${version}`;
    const [result] = resultsOf([finding(id, title, { subject, package: name, version })]);
    expect(result?.message.text).toBe(text);
    // What follows the package is the message as it was: title, place, remediation.
    expect(result?.message.text.slice(`${subject}: `.length)).toBe(`${title} ${AS_BEFORE}`);
  });

  it.each([
    ['no package and no version', { subject: 'x' }],
    ['a package and no version', { subject: 'x', package: 'baip-fixture-merge' }],
    ['a version and no package', { subject: 'x', version: '4.17.20' }],
    ['a package that is not text', { subject: 'x', package: 7, version: '4.17.20' }],
    ['a version that is not text', { subject: 'x', package: 'baip-fixture-merge', version: null }],
    ['a version that is a list', { subject: 'x', package: 'baip-fixture-merge', version: ['1'] }],
  ])('is as it was for a finding of those rules with %s in its evidence', (_name, evidence) => {
    for (const [id, title] of [
      ['DEP_KNOWN_CVE', 'Dependency with a known vulnerability'],
      ['DEP_DEPRECATED', 'Deprecated dependency'],
    ] as const) {
      const [result] = resultsOf([finding(id, title, evidence)]);
      expect(result?.message.text).toBe(`${title} ${AS_BEFORE}`);
    }
  });

  it('is as it was for every other rule, whatever its evidence names', async () => {
    const evidence = { subject: 'x', package: 'baip-fixture-merge', version: '4.17.20' };
    for (const id of ['DEP_NOT_CHECKED', 'DEP_LOCKFILE_MISSING', 'TEST_RULE', 'DEP_KNOWN_CVE_2']) {
      const [result] = resultsOf([finding(id, 'Some title', evidence)]);
      expect(result?.message.text, id).toBe(`Some title ${AS_BEFORE}`);
    }
    // A Cloud Foundry finding names its app, as before.
    const data = await acmeReport();
    const cf = (JSON.parse(renderSarif(data)) as { runs: { results: Result[] }[] }).runs[0]!;
    expect(cf.results.length).toBeGreaterThan(0);
    for (const [index, result] of cf.results.entries()) {
      const { title, app, remediation } = data.findings[index]!;
      expect(result.message.text).toBe(
        `${title} (${app.org}/${app.space}/${app.name}). ${remediation}`,
      );
    }
  });

  it('is no part of the fingerprint: an alert keeps its history', () => {
    const named = { subject: 'baip-fixture-merge@4.17.20', package: 'baip-fixture-merge' };
    const [withVersion, without] = resultsOf([
      finding('DEP_KNOWN_CVE', 'Dependency with a known vulnerability', {
        ...named,
        version: '4.17.20',
      }),
      finding('DEP_KNOWN_CVE', 'Dependency with a known vulnerability', named),
    ]);
    expect(withVersion?.message.text).not.toBe(without?.message.text);
    const expected = sha256(
      'DEP_KNOWN_CVE:project:acme-incidents:package-lock.json:baip-fixture-merge@4.17.20',
    );
    for (const result of [withVersion, without]) {
      expect(result?.partialFingerprints).toEqual({
        'baipLensFinding/v1': expected,
        primaryLocationLineHash: expected,
      });
    }
  });

  /*
   * The sample project report (`npm run sample`) as it was before the message
   * named the package: the fingerprints of its eight results of the two rules,
   * taken from reports/sample-project/baip-lens-report.sarif of that build.
   */
  it('names the package in the sample project report, under the fingerprints the results had before', async () => {
    const BEFORE: [rule: string, subject: string, fingerprint: string][] = [
      [
        'DEP_KNOWN_CVE',
        '@baip-fixture/odata@3.1.0',
        '91ffca42c342c7d4c75e311ef4a7d7800dfadc50abf24fb6e6e1bdede3da71fe',
      ],
      [
        'DEP_KNOWN_CVE',
        'baip-fixture-queue@5.0.2',
        'e4c04542de4174b1bcd4023c93564f25cfb8c02e1e9283d8cba478f3d9a4a115',
      ],
      [
        'DEP_KNOWN_CVE',
        'baip-fixture-merge@4.17.20',
        '4ce596378880fe58477bc19fe9659276eb390ef62453c94bd3eb628daa0387fe',
      ],
      [
        'DEP_DEPRECATED',
        'baip-fixture-legacy-http@1.9.3',
        '7a366060a3cfbbbe0e166b803b89bfc575389f651ecdf02344b55dbb403a2598',
      ],
      [
        'DEP_KNOWN_CVE',
        'baip-fixture-merge@3.10.1',
        '03c5f298dfbc1f80aa6f8d0789f1b0a8a703abc4d325979409343a400670df6d',
      ],
      [
        'DEP_KNOWN_CVE',
        'baip-fixture-watcher@2.3.3',
        '1af83a436b60829d0c12cd47ee3b496882b62b29a90a311c28e046d9ef5bace6',
      ],
      [
        'DEP_DEPRECATED',
        'baip-fixture-mkdir@0.5.1',
        'b18b06d187b0336c226228c32f13f91a647c5aa200005936b48a2962275d91e4',
      ],
      [
        'DEP_KNOWN_CVE',
        'baip-fixture-mkdir@0.5.1',
        '6e40ebd087b1cf010de3b4f98251e0f191e7da0442d2a92edbf28b616b49466b',
      ],
    ];
    const golden = new URL('../fixtures/sample-project-snapshot.json', import.meta.url);
    const snapshot = reanalyze(SnapshotSchema.parse(JSON.parse(await readFile(golden, 'utf8'))));
    const data = toReportData(snapshot);
    const { results } = (JSON.parse(renderSarif(data)) as { runs: { results: Result[] }[] })
      .runs[0]!;
    expect(results).toHaveLength(data.findings.length);
    const ofPackages = results.filter(
      (result) => result.ruleId === 'DEP_KNOWN_CVE' || result.ruleId === 'DEP_DEPRECATED',
    );
    expect(
      ofPackages.map((result) => [
        result.ruleId,
        result.properties.evidence.subject,
        result.partialFingerprints['baipLensFinding/v1'],
      ]),
    ).toEqual(BEFORE);
    for (const result of ofPackages) {
      const subject = String(result.properties.evidence.subject);
      expect(result.message.text.startsWith(`${subject}: `), subject).toBe(true);
      expect(result.partialFingerprints.primaryLocationLineHash).toBe(
        result.partialFingerprints['baipLensFinding/v1'],
      );
      // What the fingerprint is made of: rule, project, lockfile and subject, and no message.
      expect(result.partialFingerprints['baipLensFinding/v1']).toBe(
        sha256(`${result.ruleId}:project:acme-incidents:package-lock.json:${subject}`),
      );
    }
    // Every other result of the sample reads as before: it begins with its title.
    for (const [index, result] of results.entries()) {
      if (ofPackages.includes(result)) continue;
      expect(result.message.text.startsWith(`${data.findings[index]!.title} (local/`)).toBe(true);
    }
    // No two of them read alike any more.
    expect(new Set(ofPackages.map((result) => result.message.text)).size).toBe(BEFORE.length);
  });
});

/*
 * The one number of the report data that says whether a project scan asked
 * anybody about a package. The Overview of the HTML report names OSV.dev and
 * the npm registry only when it is above zero: a scan whose lockfiles held no
 * public package made no request, and its two lookup checks still read `ran`.
 */
describe('the count of the packages a lookup asked about', () => {
  const golden = new URL('../fixtures/sample-project-snapshot.json', import.meta.url);
  const sample = async (): Promise<Snapshot> =>
    SnapshotSchema.parse(JSON.parse(await readFile(golden, 'utf8')));

  it('is the number of distinct package versions the lockfile step kept', async () => {
    const snapshot = await sample();
    expect(snapshot.options.dependencyCheck).toBe(true);
    const kept = snapshot.raw.projects[0]?.dependencies?.packages ?? [];
    expect(kept).toHaveLength(9);
    expect(toReportData(snapshot).summary.packagesToLookUp).toBe(9);
  });

  it('counts a package version once, however many projects and lockfiles hold it', async () => {
    const snapshot = await sample();
    const [project] = snapshot.raw.projects;
    const twin = { ...project!, id: 'acme-twin' };
    const twice = { ...snapshot, raw: { ...snapshot.raw, projects: [project!, twin] } };
    expect(toReportData(twice).summary.packagesToLookUp).toBe(9);
  });

  it('is the length of the list the lookup itself asks about', async () => {
    const snapshot = await sample();
    const [project] = snapshot.raw.projects;
    const packages = project!.dependencies!.packages;
    // A second project that shares some packages, adds a version of its own and repeats one.
    const other = {
      ...project!,
      id: 'acme-other',
      dependencies: {
        ...project!.dependencies!,
        packages: [
          ...packages.slice(0, 4),
          { ...packages[0]!, version: '99.0.1' },
          { ...packages[0]!, version: '99.0.1' },
        ],
      },
    };
    for (const projects of [[project!], [project!, other], [other], []]) {
      const scanned = { ...snapshot, raw: { ...snapshot.raw, projects } };
      expect(toReportData(scanned).summary.packagesToLookUp).toBe(
        packagesToLookUp(projects).length,
      );
    }
    expect(packagesToLookUp([project!, other])).toHaveLength(10);
  });

  it('is zero when no package was kept: the checks ran, and nothing was asked', async () => {
    const snapshot = await sample();
    const [project] = snapshot.raw.projects;
    const dependencies = { ...project!.dependencies!, packages: [] };
    for (const emptied of [
      { ...project!, dependencies },
      { ...project!, dependencies: null },
    ]) {
      const none = { ...snapshot, raw: { ...snapshot.raw, projects: [emptied] } };
      expect(toReportData(none).summary.packagesToLookUp).toBe(0);
    }
  });

  it('is not there when the lookup was off, for a project and for a landscape', async () => {
    const snapshot = await sample();
    const off = { ...snapshot, options: { ...snapshot.options, dependencyCheck: false } };
    expect(toReportData(off).summary).not.toHaveProperty('packagesToLookUp');
    expect(renderJsonSummary(toReportData(off))).not.toContain('packagesToLookUp');
    expect((await acmeReport()).summary).not.toHaveProperty('packagesToLookUp');
  });

  it('is a number and nothing else: the summary names no package', async () => {
    const snapshot = await sample();
    const summary = renderJsonSummary(toReportData(snapshot));
    for (const { name } of snapshot.raw.projects[0]?.dependencies?.packages ?? []) {
      expect(summary, name).not.toContain(name);
    }
  });
});

describe('HTML report', () => {
  const template = `<!doctype html><html><head><title>t</title></head><body>${DATA_PLACEHOLDER}<script>const x = "$&";</script></body></html>`;

  it('injects the data exactly once, safely escaped', async () => {
    const data = await acmeReport();
    data.findings[0]!.title = '</script><script>alert(1)</script> $& $1';
    const html = renderHtml(data, template);
    expect(html).not.toContain(DATA_PLACEHOLDER);
    expect(html).not.toContain('</script><script>alert(1)');
    expect(html).toContain('\\u003c/script\\u003e');
    const json = /<script type="application\/json" id="baip-lens-data">(.*?)<\/script>/s.exec(
      html,
    )?.[1];
    const embedded = JSON.parse(json ?? 'null') as {
      summary: { apps: number };
      findings: { title: string }[];
    };
    expect(embedded).toMatchObject({ summary: { apps: 8 } });
    expect(embedded.findings[0]?.title).toBe('</script><script>alert(1)</script> $& $1');
  });

  it('rejects a template without exactly one placeholder', async () => {
    const data = await acmeReport();
    expect(() => renderHtml(data, '<html></html>')).toThrow(/exactly once \(found 0\)/);
    expect(() => renderHtml(data, DATA_PLACEHOLDER + DATA_PLACEHOLDER)).toThrow(/found 2/);
  });

  it('accepts a placeholder that a formatter wrapped over several lines', async () => {
    const data = await acmeReport();
    const wrapped =
      '<body>\n    <script type="application/json" id="baip-lens-data">\n      <!--BAIP_LENS_DATA-->\n    </script>\n</body>';
    const html = renderHtml(data, wrapped);
    expect(html).not.toContain('BAIP_LENS_DATA');
    expect(html).toMatch(/<script type="application\/json" id="baip-lens-data">\{.*\}<\/script>/s);
  });

  it('escapes JS line separators', () => {
    expect(scriptSafeJson({ s: 'a\u2028b\u2029c' })).toBe('{"s":"a\\u2028b\\u2029c"}');
  });
});

describe('parseFormats', () => {
  it('accepts a comma list and removes duplicates', () => {
    expect(parseFormats('html, JSON,json')).toEqual(['html', 'json']);
  });
  it('rejects unknown formats', () => {
    expect(() => parseFormats('pdf')).toThrow(/Unknown report format "pdf"/);
    expect(() => parseFormats('')).toThrow(/Unknown report format/);
  });
});
