import { Command, CommanderError, Option } from 'commander';
import { reanalyze } from './analyzers/index.js';
import {
  type FailOn,
  type ProjectConfig,
  type ReportConfig,
  type ScanConfig,
  failThreshold,
  parseApiUrl,
  parseProjectConfig,
  parseReportConfig,
  parseScanConfig,
} from './config.js';
import { createDependencyLookup } from './dependencyCheck.js';
import { formatDoctor, runDoctor } from './doctor.js';
import { type OpenInBrowser, openInBrowser } from './guided/open.js';
import { type Prompter, TerminalPrompter, WizardCancelled } from './guided/prompt.js';
import { regionListLines } from './guided/regions.js';
import { runWizard } from './guided/wizard.js';
import { ConfigError } from './http/errors.js';
import type { FetchLike } from './http/httpClient.js';
import { sanitizeOutput } from './io/redact.js';
import { meetsThreshold } from './model/severity.js';
import type { ReportData, Snapshot } from './model/snapshot.js';
import { type DependencyLookup, scanProject } from './project.js';
import type { SshConnect } from './remote/session.js';
import { scanApp } from './remote/scanApp.js';
import { writeReports } from './reporters/index.js';
import { toReportData } from './reporters/reportData.js';
import { scan } from './scan.js';
import {
  loadableSnapshotText,
  readSnapshot,
  writeSnapshot,
  writeSnapshotText,
} from './snapshot.js';
import { TOOL_NAME, TOOL_VERSION } from './version.js';

export interface CliIo {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  env: NodeJS.ProcessEnv;
  /** Whether a person is at the keyboard; decides if no arguments start guided mode. */
  isTTY?: boolean;
  /** Working directory for guided mode and doctor (default: process.cwd()). */
  cwd?: string;
  /** Injected in tests: scripted answers instead of the terminal. */
  prompter?: Prompter;
  /** Injected in tests: never open a browser. */
  open?: OpenInBrowser | null;
  /** Injected in tests. */
  fetch?: FetchLike;
  /** Injected in tests: no SSH connection to a real app. */
  sshConnect?: SshConnect;
  /** Injected in tests. */
  now?: () => Date;
  /** Injected in tests to skip the backoff between two tries of a dependency lookup. */
  sleep?: (ms: number) => Promise<void>;
}

export const EXIT = { ok: 0, findings: 1, error: 2 } as const;

const DEFAULT_FORMATS = 'html,json,csv,sarif';
const FAIL_ON_HELP = 'exit 1 on a finding at or above: critical, high, medium, low, info';
const API_HELP = `CF API endpoint or region, e.g. eu10, us10-001 or https://api.cf.eu10.hana.ondemand.com (all regions: ${TOOL_NAME} regions)`;

function exitCodeFor(data: ReportData, failOn: FailOn): number {
  const threshold = failThreshold(failOn);
  if (threshold === undefined) return EXIT.ok;
  return data.findings.some((f) => meetsThreshold(f.severity, threshold)) ? EXIT.findings : EXIT.ok;
}

/** A snapshot written by `baip-lens project`: no org, one local project or one project per deployed app. */
function isProjectScan(data: ReportData): boolean {
  return data.scope.orgs.length === 0 && (data.scope.projects?.length ?? 0) > 0;
}

function scannedLine(data: ReportData): string {
  if (isProjectScan(data)) {
    const ids = data.scope.projects ?? [];
    // `project --cf` read the files through a CF API, one project per app; `project --path` did not.
    const deployed = ids.length === 1 ? 'deployed app' : 'deployed apps';
    const what = data.scope.apiEndpoint === undefined ? 'project' : deployed;
    return `Scanned ${what} ${ids.join(', ')}`;
  }
  return `Scanned ${data.summary.apps} app(s) in ${[data.scope.orgs.join(', '), ...(data.scope.spaces ?? [])].join(' / ')}`;
}

function printSummary(data: ReportData, files: string[], io: CliIo): void {
  const s = data.summary.findingsBySeverity;
  const skipped = data.summary.checksSkipped;
  io.stdout(
    `${scannedLine(data)}: ` +
      `${data.summary.findings} finding(s) (${s.critical} critical, ${s.high} high, ` +
      `${s.medium} medium, ${s.low} low, ${s.info} info)` +
      `${skipped > 0 ? `, ${skipped} check(s) skipped` : ''}.\n`,
  );
  for (const check of data.checks.filter((c) => c.status === 'skipped')) {
    io.stdout(`  skipped ${check.id}: ${check.reason ?? ''}\n`);
  }
  io.stdout(`Wrote:\n${files.map((f) => `  ${f}\n`).join('')}`);
  io.stdout(
    isProjectScan(data)
      ? 'Reports describe your project (file, service, entity and role names). Share them only with people who may see it, and do not commit them.\n'
      : 'Reports describe your landscape (org, space, app and route names). Share them only with people who may see it, and do not commit them.\n',
  );
}

async function runScan(config: ScanConfig, io: CliIo): Promise<number> {
  const log = config.quiet ? () => {} : (message: string) => io.stderr(`${message}\n`);
  // Read and validated before the scan starts, so a bad file costs no request.
  const previous = config.previous === undefined ? undefined : await readSnapshot(config.previous);
  const snapshot = await scan({
    apiUrl: config.api,
    org: config.org,
    space: config.space,
    deep: config.deep,
    probeRoutes: config.probeRoutes,
    concurrency: config.concurrency,
    trafficCheck: config.trafficCheck,
    minTrafficWindowHours: config.minTrafficWindow,
    trafficPages: config.trafficPages,
    previous,
    env: io.env,
    fetch: io.fetch,
    now: io.now,
    log,
  });
  const snapshotPath = await writeSnapshot(snapshot, config.out);
  const data = toReportData(snapshot);
  const files = await writeReports(data, config.format, config.out);
  if (!config.quiet) printSummary(data, [snapshotPath, ...files], io);
  return exitCodeFor(data, config.failOn);
}

/** The picker for `project --cf`: scripted in tests, the terminal when a person is there. */
function appPrompter(io: CliIo): Prompter | undefined {
  if (io.prompter) return io.prompter;
  if (!isInteractive(io)) return undefined;
  return new TerminalPrompter(process.stdin, process.stdout, {
    // Ctrl+C while connecting or reading: stop now; nothing has been written yet.
    onInterrupt: () => {
      io.stdout('\nCancelled.\n');
      process.exit(130);
    },
  });
}

/**
 * `project --cf`: one deployed app, or every app of a deployed project (MTA),
 * picked from the cf target space or named with --app or --mta.
 */
async function scanDeployedApp(
  config: ProjectConfig,
  io: CliIo,
  log: (message: string) => void,
  lookup: DependencyLookup,
): Promise<Snapshot> {
  const named = config.app !== undefined || config.mta !== undefined;
  const prompter = named ? undefined : appPrompter(io);
  try {
    return await scanApp({
      apiUrl: config.api,
      org: config.org,
      space: config.space,
      app: config.app,
      mta: config.mta,
      mtaNamespace: config.mtaNamespace,
      env: io.env,
      prompter,
      fetch: io.fetch,
      sshConnect: io.sshConnect,
      now: io.now,
      log,
      dependencyExclude: config.dependencyExclude,
      lookup,
    });
  } finally {
    prompter?.close();
  }
}

/** What to do when the result of a project scan is larger than a snapshot may be. */
const TOO_LARGE_ADVICE = {
  cf: 'Read fewer apps at a time (--app <name>), or run it again with --no-dependency-check.',
  path: 'Scan a part of the project at a time (--path <sub-folder>), or run it again with --no-dependency-check.',
} as const;

async function runProject(config: ProjectConfig, io: CliIo): Promise<number> {
  const log = config.quiet ? () => {} : (message: string) => io.stderr(`${message}\n`);
  // The one place a project scan gets its network step from: the scan itself makes no request about a package.
  const lookup = createDependencyLookup({
    enabled: config.dependencyCheck,
    userAgent: `${TOOL_NAME}/${TOOL_VERSION}`,
    fetch: io.fetch,
    sleep: io.sleep,
    log,
  });
  let snapshot: Snapshot;
  if (config.cf) {
    try {
      snapshot = await scanDeployedApp(config, io, log, lookup);
    } catch (error) {
      if (!(error instanceof WizardCancelled)) throw error;
      io.stdout(`${error.message}\n`);
      return EXIT.ok;
    }
  } else {
    if (config.path === undefined)
      throw new ConfigError("required option '--path <dir>' not specified");
    snapshot = await scanProject({
      path: config.path,
      outDir: config.out,
      now: io.now,
      log,
      dependencyExclude: config.dependencyExclude,
      lookup,
    });
  }
  // Before anything is written: a result `report --from` would refuse leaves no file behind.
  const text = loadableSnapshotText(snapshot, TOO_LARGE_ADVICE[config.cf ? 'cf' : 'path']);
  const snapshotPath = await writeSnapshotText(text, snapshot.scannedAt, config.out);
  const data = toReportData(snapshot);
  const files = await writeReports(data, config.format, config.out);
  if (!config.quiet) printSummary(data, [snapshotPath, ...files], io);
  return exitCodeFor(data, config.failOn);
}

async function runReport(config: ReportConfig, io: CliIo): Promise<number> {
  const snapshot = reanalyze(await readSnapshot(config.from));
  const data = toReportData(snapshot);
  const files = await writeReports(data, config.format, config.out);
  printSummary(data, files, io);
  return exitCodeFor(data, config.failOn);
}

/** Whether a person is at the keyboard (both streams are terminals). */
function isInteractive(io: CliIo): boolean {
  return io.isTTY ?? (process.stdin.isTTY === true && process.stdout.isTTY === true);
}

async function runGuided(io: CliIo, open: boolean): Promise<number> {
  const prompter =
    io.prompter ??
    new TerminalPrompter(process.stdin, process.stdout, {
      // Ctrl+C while connecting or scanning: stop now, as the banner promises.
      onInterrupt: () => {
        io.stdout('\nCancelled.\n');
        process.exit(130);
      },
    });
  return runWizard({
    prompter,
    env: io.env,
    cwd: io.cwd ?? process.cwd(),
    open: open ? (io.open === undefined ? openInBrowser : io.open) : null,
    fetch: io.fetch,
    now: io.now,
  });
}

async function runDoctorCommand(io: CliIo, options: Record<string, unknown>): Promise<number> {
  const api = typeof options.api === 'string' ? parseApiUrl(options.api) : undefined;
  const checks = await runDoctor({
    api,
    env: io.env,
    cwd: io.cwd ?? process.cwd(),
    fetch: io.fetch,
    now: io.now ? () => io.now!().getTime() : undefined,
  });
  io.stdout(formatDoctor(checks));
  return checks.every((c) => c.ok) ? EXIT.ok : EXIT.error;
}

/**
 * `--dependency-exclude` given more than once: the lists are joined into one,
 * so that each of them holds its packages back. Without this the last flag
 * would replace the ones before it, and the packages they named would be
 * looked up.
 */
function joinLists(list: string, before: string | undefined): string {
  return before === undefined ? list : `${before},${list}`;
}

const GUIDED_HINT =
  'No arguments: guided mode starts when a person is at the terminal. In scripts, use `baip-lens scan --api <url> --org <name>`.\n';

function buildProgram(io: CliIo, setExit: (code: number) => void): Command {
  const program = new Command()
    .name(TOOL_NAME)
    .description(
      'Read-only scanner for Cloud Foundry landscapes on SAP BTP. Not affiliated with SAP.',
    )
    .version(TOOL_VERSION, '-V, --version')
    .exitOverride()
    .configureOutput({ writeOut: io.stdout, writeErr: io.stderr })
    .showHelpAfterError();

  program
    .command('scan')
    .description('scan one CF org (GET requests only) and write a snapshot and reports')
    .requiredOption('--api <url>', API_HELP)
    .requiredOption('--org <name>', 'org to scan')
    .option('--space <name>', 'scan only this space')
    .option('--deep', 'also run checks that need SpaceDeveloper or SpaceSupporter', false)
    // Reserved for the UI5 rule; nothing probes app routes in 0.1.x, so it stays out of --help.
    .addOption(new Option('--no-probe-routes', 'reserved, no effect yet').hideHelp())
    .option('--out <dir>', 'output directory', './reports')
    .option('--format <list>', 'report formats: html,json,csv,sarif', DEFAULT_FORMATS)
    .option('--fail-on <severity>', FAIL_ON_HELP, 'none')
    .option('--concurrency <n>', 'parallel API requests (1-20)', '5')
    .option('--no-traffic-check', 'do not read router access logs from Log Cache (APP_IDLE)')
    .option(
      '--min-traffic-window <hours>',
      'with less Log Cache history than this, an app is unknown rather than idle',
      '12',
    )
    .option('--traffic-pages <n>', 'pages of up to 1000 log envelopes read per app (1-20)', '5')
    .option(
      '--previous <snapshot>',
      "an earlier snapshot of the same org: carries each app's traffic history forward (APP_IDLE)",
    )
    .option('--quiet', 'print errors only', false)
    .action(async (options: Record<string, unknown>) => {
      setExit(await runScan(parseScanConfig(options), io));
    });

  program
    .command('project')
    .description(
      'scan a CAP or MTA project: a local folder (--path: file reads only) or a deployed app or project (--cf: read-only over SSH); the names and versions of its public npm packages are looked up on OSV.dev and the npm registry',
    )
    .option('--path <dir>', 'project directory (contains package.json, mta.yaml or .cdsrc.json)')
    .option(
      '--cf',
      'read a deployed app or project instead: pick it from the apps in your `cf target` space (needs Space Developer)',
      false,
    )
    .option('--app <name>', 'with --cf: the app to read, without asking')
    .option(
      '--mta <id>',
      'with --cf: read every app of this deployed project (MTA), without asking',
    )
    .option(
      '--mta-namespace <name>',
      'with --cf and --mta: the namespace of the deployment, "" for the one without',
    )
    .option('--api <url>', 'with --cf: CF API endpoint or region (default: the cf CLI target)')
    .option('--org <name>', 'with --cf: org (default: the cf CLI target)')
    .option('--space <name>', 'with --cf: space (default: the cf CLI target)')
    .option('--no-dependency-check', 'do not look up npm packages on OSV.dev and the npm registry')
    .option(
      '--dependency-exclude <list>',
      'comma-separated package names or patterns such as @acme/* that are never looked up and never kept from a lockfile (the flag may be repeated)',
      joinLists,
    )
    .option('--out <dir>', 'output directory', './reports')
    .option('--format <list>', 'report formats: html,json,csv,sarif', DEFAULT_FORMATS)
    .option('--fail-on <severity>', FAIL_ON_HELP, 'none')
    .option('--quiet', 'print errors only', false)
    .action(async (options: Record<string, unknown>) => {
      setExit(await runProject(parseProjectConfig(options), io));
    });

  program
    .command('report')
    .description('re-analyze a snapshot offline and write reports')
    .requiredOption(
      '--from <snapshot>',
      'snapshot JSON written by `baip-lens scan` or `baip-lens project`',
    )
    .option('--format <list>', 'report formats: html,json,csv,sarif', DEFAULT_FORMATS)
    .option('--out <dir>', 'output directory', './reports')
    .option('--fail-on <severity>', FAIL_ON_HELP, 'none')
    .action(async (options: Record<string, unknown>) => {
      setExit(await runReport(parseReportConfig(options), io));
    });

  program
    .command('guided')
    .description('answer four questions and get a report (what `baip-lens` with no arguments does)')
    .option('--no-open', 'do not open the report in the browser')
    .action(async (options: { open: boolean }) => {
      if (!io.prompter && !isInteractive(io)) {
        io.stderr(GUIDED_HINT);
        setExit(EXIT.error);
        return;
      }
      setExit(await runGuided(io, options.open));
    });

  program
    .command('doctor')
    .description('check Node.js, network, certificates, login and output folder, with plain fixes')
    .option('--api <url>', 'CF API endpoint or region to test (default: the cf CLI target)')
    .action(async (options: Record<string, unknown>) => {
      setExit(await runDoctorCommand(io, options));
    });

  program
    .command('regions')
    .description('list the Cloud Foundry regions you can type instead of an API endpoint')
    .action(() => {
      io.stdout(`${regionListLines().join('\n')}\n`);
      io.stdout(
        `Type the region where guided mode asks for it, or pass it to --api, for example: ${TOOL_NAME} scan --api eu10 --org <name>\n`,
      );
    });

  program
    .command('version')
    .description('print the version')
    .action(() => {
      io.stdout(`${TOOL_NAME} ${TOOL_VERSION}\n`);
    });

  return program;
}

/** Runs the CLI and returns the exit code: 0 ok, 1 findings at --fail-on, 2 tool error. */
export async function main(argv: string[], rawIo: CliIo): Promise<number> {
  // Every byte that reaches the terminal is stripped of escape sequences and
  // anything shaped like a token (docs/security-review.md SEC-04, SEC-17).
  const io: CliIo = {
    ...rawIo,
    stdout: (text) => rawIo.stdout(sanitizeOutput(text)),
    stderr: (text) => rawIo.stderr(sanitizeOutput(text)),
  };
  let exitCode: number = EXIT.ok;
  const program = buildProgram(io, (code) => {
    exitCode = code;
  });
  try {
    if (argv.length === 0) {
      if (isInteractive(io)) return await runGuided(io, true);
      io.stderr(GUIDED_HINT);
      program.outputHelp({ error: true });
      return EXIT.error;
    }
    await program.parseAsync(argv, { from: 'user' });
    return exitCode;
  } catch (error) {
    if (error instanceof CommanderError) {
      return error.exitCode === 0 ? EXIT.ok : EXIT.error;
    }
    const message = error instanceof Error ? error.message : String(error);
    io.stderr(`${TOOL_NAME}: ${message}\n`);
    if (io.env.BAIP_LENS_DEBUG && error instanceof Error && error.stack)
      io.stderr(`${error.stack}\n`);
    return EXIT.error;
  }
}
