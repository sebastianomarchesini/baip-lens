import { ANALYZERS } from '../analyzers/index.js';
import { emptySeverityCounts } from '../model/severity.js';
import type { ReportData, Snapshot } from '../model/snapshot.js';

/**
 * How many package versions the lookup of a project scan had to ask about:
 * the distinct `name@version` pairs the lockfile step kept, over all
 * projects, as `packagesToLookUp` of `src/dependencyCheck.ts` lists them. It
 * says what was to be looked up, not that a source answered: the checks say
 * that. They are counted from the raw data, so `report --from` gives the
 * same number offline. Undefined when the lookup was off: nothing was asked.
 */
function countToLookUp(snapshot: Snapshot): number | undefined {
  if (!snapshot.options.dependencyCheck) return undefined;
  const distinct = new Set<string>();
  for (const project of snapshot.raw.projects) {
    for (const { name, version } of project.dependencies?.packages ?? []) {
      // A name holds no blank, so the key cannot stand for two packages.
      distinct.add(`${name} ${version}`);
    }
  }
  return distinct.size;
}

/** The report view of a snapshot: no raw data, plus summary and rule metadata. */
export function toReportData(snapshot: Snapshot): ReportData {
  const findingsBySeverity = emptySeverityCounts();
  for (const finding of snapshot.findings) findingsBySeverity[finding.severity] += 1;
  const toLookUp = countToLookUp(snapshot);
  return {
    schemaVersion: snapshot.schemaVersion,
    tool: snapshot.tool,
    scannedAt: snapshot.scannedAt,
    scope: snapshot.scope,
    options: snapshot.options,
    checks: snapshot.checks,
    apps: snapshot.apps,
    findings: snapshot.findings,
    rules: ANALYZERS.map((a) => a.rule),
    summary: {
      apps: snapshot.apps.filter((app) => app.kind === 'app').length,
      projects: snapshot.apps.filter((app) => app.kind === 'project').length,
      findings: snapshot.findings.length,
      findingsBySeverity,
      checksSkipped: snapshot.checks.filter((c) => c.status === 'skipped').length,
      // Only the number: no name of a package is in the summary.
      ...(toLookUp === undefined ? {} : { packagesToLookUp: toLookUp }),
    },
  };
}
