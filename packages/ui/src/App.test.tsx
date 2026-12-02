import { QueryClient } from '@tanstack/react-query';
import { render, screen, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import type { Finding } from '@baip-lens/model';
import { App } from './App';
import { DATA_ELEMENT_ID } from './data/report';
import { findingHeading } from './pages/Findings';
import projectSample from './test/fixtures/report-project.json';
import sample from './test/fixtures/report.json';

function embed(data: unknown): void {
  const script = document.createElement('script');
  script.type = 'application/json';
  script.id = DATA_ELEMENT_ID;
  script.textContent = typeof data === 'string' ? data : JSON.stringify(data);
  document.body.append(script);
}

function renderAt(hash: string) {
  window.location.hash = hash;
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(<App queryClient={queryClient} />);
}

describe('report UI', () => {
  it('shows the key figures on the overview', async () => {
    embed(sample);
    renderAt('#/');
    const kpis = await screen.findByRole('region', { name: 'Key figures' });
    const values = within(kpis)
      .getAllByText(/^(\d+|—)$/)
      .map((el) => el.textContent);
    // Apps scanned, critical + high, idle apps, EOL runtimes (not checked)
    expect(values).toEqual(['8', '0', '3', '—']);
    // The idle figure names each signal with its confidence, and how many apps are unknown.
    expect(
      kpis.querySelector('ui5-card-header[title-text="Idle apps"]')?.getAttribute('subtitle-text'),
    ).toBe('1 stopped 90+ days (high) · 1 no traffic (high) · 1 no route (high) · 2 unknown');
  });

  it('lists findings grouped by rule with remediation and evidence', async () => {
    embed(sample);
    renderAt('#/findings');
    expect(await screen.findByText('Last deployed 30 months ago')).toBeInTheDocument();
    // Three APP_NO_RECENT_DEPLOY findings and three APP_IDLE findings.
    expect(screen.getAllByRole('article')).toHaveLength(6);
    expect(screen.getAllByText(/cf restage/)).toHaveLength(3);
    expect(screen.getAllByText('ageDays')).toHaveLength(3);
    expect(screen.getByText('Started, but no route is mapped')).toBeInTheDocument();
    expect(screen.getByText(/cf map-route/)).toBeInTheDocument();
  });

  it('filters findings by severity from the URL', async () => {
    embed(sample);
    renderAt('#/findings?severity=medium');
    expect(await screen.findByText('Last deployed 30 months ago')).toBeInTheDocument();
    expect(screen.getAllByRole('article')).toHaveLength(1);
  });

  it('filters findings by app from the URL', async () => {
    embed(sample);
    const app = sample.apps.find((a) => a.name === 'docs-static');
    renderAt(`#/findings?app=${app?.guid ?? ''}`);
    expect(
      await screen.findByText(/Showing findings for acme-prod \/ dev \/ docs-static/),
    ).toBeInTheDocument();
    expect(screen.getAllByRole('article')).toHaveLength(1);
  });

  it('shows an empty state when a filter matches nothing', async () => {
    embed(sample);
    renderAt('#/findings?severity=critical');
    await screen.findByText('Severity');
    expect(screen.queryAllByRole('article')).toHaveLength(0);
    expect(document.querySelector('[title-text="No findings match the filters"]')).not.toBeNull();
  });

  it('explains when the file holds no scan data', async () => {
    // Outside dev mode there is no sample fallback.
    vi.stubEnv('DEV', false);
    embed('<!--BAIP_LENS_DATA-->');
    renderAt('#/');
    await screen.findByRole('main');
    expect(await screen.findByText(/not affiliated with SAP/)).toBeInTheDocument();
    expect(document.querySelector('[title-text="No scan data in this file"]')).not.toBeNull();
  });

  it('shows project key figures on the overview of a project scan', async () => {
    embed(projectSample);
    renderAt('#/');
    const kpis = await screen.findByRole('region', { name: 'Key figures' });
    // Card titles render inside the UI5 shadow DOM; the attribute is what we can see.
    const labels = [...kpis.querySelectorAll('ui5-card-header')].map((el) =>
      el.getAttribute('title-text'),
    );
    expect(labels).toEqual([
      'Projects scanned',
      'Critical and high findings',
      'Services open to all users',
      'Personal data without annotations',
    ]);
    const values = within(kpis)
      .getAllByText(/^(\d+|—)$/)
      .map((el) => el.textContent);
    // Projects scanned, critical + high, services open, entities without annotations
    expect(values).toEqual(['1', '7', '1', '2']);
    expect(document.querySelector('ui5-card-header[title-text="Top risks"]')).not.toBeNull();
    expect(document.querySelector('ui5-card-header[title-text="Top risky apps"]')).toBeNull();
    expect(screen.getByText(/The project acme-incidents was scanned on/)).toBeInTheDocument();
    expect(screen.getByText(/read-only scan of the project files/)).toBeInTheDocument();
    expect(document.querySelector('ui5-shellbar')?.getAttribute('secondary-title')).toMatch(
      /^acme-incidents · /,
    );
  });

  it('counts services, not projects, in the project key figures', async () => {
    const twoServices = structuredClone(projectSample);
    const open = twoServices.findings.find((f) => f.id === 'CAP_SERVICE_NO_RESTRICTION')!;
    const second = structuredClone(open);
    second.evidence.subject = 'ProcessorService';
    twoServices.findings.push(second);
    embed(twoServices);
    renderAt('#/');
    const kpis = await screen.findByRole('region', { name: 'Key figures' });
    // One project, two open services: the card counts the services.
    expect(kpis.querySelector('ui5-card[accessible-name="Projects scanned: 1"]')).not.toBeNull();
    expect(
      kpis.querySelector('ui5-card[accessible-name="Services open to all users: 2"]'),
    ).not.toBeNull();
  });

  it('shows file locations and OWASP tags on the findings of a project scan', async () => {
    embed(projectSample);
    renderAt('#/findings');
    expect(await screen.findByText('srv/services.cds:4')).toBeInTheDocument();
    expect(screen.getAllByRole('article')).toHaveLength(26);
    const locations = [...document.querySelectorAll('code.finding-location')].map(
      (el) => el.textContent,
    );
    // Panels follow the rule order; the line is left out when the rule does not know it,
    // and the finding about packages that were not checked has no location at all.
    // A vulnerable package points at the lockfile that pins it (six of them), and so does a
    // deprecated one (two).
    expect(locations).toEqual([
      'package.json',
      'package.json',
      'package.json',
      'mta.yaml',
      'db/schema.cds:10',
      'db/schema.cds:22',
      'srv/services.cds:4',
      'srv/services.cds:12',
      'xs-security.json',
      'app/incidents/xs-app.json',
      'app/incidents/xs-app.json',
      'mta_archives/acme-incidents_1.0.0.mtar',
      'db/data/acme.incidents-Customers.csv',
      'test/data/POISON-headerless.csv',
      'app/incidents/webapp/index.html:7',
      'app/incidents/webapp/test/flpSandbox.html:9',
      'app/launchpage.html:6',
      'package-lock.json',
      'package-lock.json',
      'package-lock.json',
      'package-lock.json',
      'package-lock.json',
      'package-lock.json',
      'package-lock.json',
      'package-lock.json',
    ]);
    const panel = document.querySelector(
      'ui5-panel[header-text="Service is open to every authenticated user (1) · OWASP A01:2025"]',
    );
    expect(panel).not.toBeNull();
    expect(panel?.getAttribute('title')).toBe(
      'OWASP Top 10 (2025): A01:2025 Broken Access Control',
    );
    expect(
      screen.getByText(
        'OWASP Top 10 (2025): A04:2025 Cryptographic Failures; A09:2025 Security Logging and Alerting Failures',
      ),
    ).toBeInTheDocument();
  });

  it('shows the vulnerable packages of a project scan with what their advisories say', async () => {
    embed(projectSample);
    renderAt('#/findings');
    await screen.findByText('srv/services.cds:4');
    const panel = document.querySelector<HTMLElement>(
      'ui5-panel[header-text="Dependency with a known vulnerability (6) · OWASP A03:2025"]',
    );
    expect(panel).not.toBeNull();
    const articles = within(panel!).getAllByRole('article');
    // Worst first: two critical, one high, two medium, one low.
    expect(
      articles.map((article) => {
        const values = [...article.querySelectorAll('dl.evidence > div')].map((row) => [
          row.querySelector('dt')?.textContent,
          row.querySelector('dd')?.textContent,
        ]);
        return Object.fromEntries(values) as Record<string, string>;
      }),
    ).toMatchObject([
      { subject: '@baip-fixture/odata@3.1.0', fixedIn: '3.1.2', score: '9.8' },
      // A value the scan does not have is a dash, never the word "null".
      { subject: 'baip-fixture-queue@5.0.2', fixedIn: '—', score: '—', severityFrom: 'malicious' },
      { subject: 'baip-fixture-merge@4.17.20', fixedIn: '—', score: '7.5', advisoryCount: '2' },
      { subject: 'baip-fixture-merge@3.10.1', fixedIn: '3.10.2', severityFrom: 'label' },
      { subject: 'baip-fixture-watcher@2.3.3', summary: '—', severityFrom: 'default' },
      { subject: 'baip-fixture-mkdir@0.5.1', scope: 'dev', direct: 'false' },
    ]);
    const first = within(articles[0]!);
    // Lists of ids are shown as they are stored.
    expect(first.getByText('["GHSA-fake-0001-baip"]')).toBeInTheDocument();
    expect(first.getByText('["CVE-2026-00001"]')).toBeInTheDocument();
    expect(
      first.getByText(
        'Requests inside a batch skip the authorization check in @baip-fixture/odata',
      ),
    ).toBeInTheDocument();
    expect(first.getByText(/^Upgrade the package to the version in `fixedIn`/)).toBeInTheDocument();
    // The page of the advisory is a link; the lockfile that pins the package is the location.
    expect(
      articles[0]!.querySelector(
        'ui5-link[href="https://osv.dev/vulnerability/GHSA-fake-0001-baip"]',
      ),
    ).not.toBeNull();
    expect(articles[0]!.querySelector('code.finding-location')?.textContent).toBe(
      'package-lock.json',
    );
    expect(within(articles[1]!).getByText(/reported as malicious code/)).toBeInTheDocument();
  });

  it('shows the deprecated packages of a project scan with what the registry says', async () => {
    embed(projectSample);
    renderAt('#/findings');
    await screen.findByText('srv/services.cds:4');
    const panel = document.querySelector<HTMLElement>(
      'ui5-panel[header-text="Deprecated dependency (2) · OWASP A03:2025"]',
    );
    expect(panel).not.toBeNull();
    const articles = within(panel!).getAllByRole('article');
    const evidence = (article: HTMLElement): Record<string, string> =>
      Object.fromEntries(
        [...article.querySelectorAll('dl.evidence > div')].map((row) => [
          row.querySelector('dt')?.textContent,
          row.querySelector('dd')?.textContent,
        ]),
      ) as Record<string, string>;
    // Worst first: the direct dependency that was given up, then the old line of another package.
    expect(articles.map(evidence)).toMatchObject([
      {
        subject: 'baip-fixture-legacy-http@1.9.3',
        direct: 'true',
        // The message as the scan stored it: cleaned there, and shown as text.
        message:
          'baip-fixture-legacy-http is no longer maintained, write to [e-mail] or see https://deprecations.example.org/legacy-http for a successor',
        latest: '2.0.1',
        latestDeprecated: 'true',
        impact: 'minor',
        easeOfAttack: 'advanced',
      },
      {
        subject: 'baip-fixture-mkdir@0.5.1',
        scope: 'dev',
        latest: '1.0.4',
        latestDeprecated: 'false',
        easeOfAttack: 'complex',
      },
    ]);
    expect(
      within(articles[0]!).getByText(/^The package was given up as a whole/),
    ).toBeInTheDocument();
    expect(
      within(articles[1]!).getByText(/^Move to a version that is not deprecated/),
    ).toBeInTheDocument();
    // An address in the message is text; the references of the finding are the links.
    expect(articles[0]!.querySelector('ui5-link[href*="deprecations.example.org"]')).toBeNull();
    expect(
      articles[0]!.querySelector(
        'ui5-link[href="https://docs.npmjs.com/cli/v11/commands/npm-deprecate"]',
      ),
    ).not.toBeNull();
    expect(articles[0]!.querySelector('code.finding-location')?.textContent).toBe(
      'package-lock.json',
    );
  });

  it('names the package in the heading of its finding, and in what a screen reader announces', async () => {
    embed(projectSample);
    renderAt('#/findings');
    await screen.findByText('srv/services.cds:4');
    const items = (title: string): { heading: string; name: string }[] => {
      const panel = document.querySelector<HTMLElement>(`ui5-panel[header-text^="${title} ("]`);
      expect(panel, title).not.toBeNull();
      return [...panel!.querySelectorAll('ui5-li-custom')].map((item) => ({
        heading: item.querySelector('.finding-header ui5-title')?.textContent ?? '',
        name: item.getAttribute('accessible-name') ?? '',
      }));
    };
    // The findings of a package rule share their title: the package tells them apart.
    const vulnerable = items('Dependency with a known vulnerability');
    expect(vulnerable.map((item) => item.heading)).toEqual([
      '@baip-fixture/odata@3.1.0: Dependency with a known vulnerability',
      'baip-fixture-queue@5.0.2: Dependency with a known vulnerability',
      'baip-fixture-merge@4.17.20: Dependency with a known vulnerability',
      'baip-fixture-merge@3.10.1: Dependency with a known vulnerability',
      'baip-fixture-watcher@2.3.3: Dependency with a known vulnerability',
      'baip-fixture-mkdir@0.5.1: Dependency with a known vulnerability',
    ]);
    expect(vulnerable.map((item) => item.name)).toEqual([
      'Critical: @baip-fixture/odata@3.1.0: Dependency with a known vulnerability, acme-incidents, package-lock.json',
      'Critical: baip-fixture-queue@5.0.2: Dependency with a known vulnerability, acme-incidents, package-lock.json',
      'High: baip-fixture-merge@4.17.20: Dependency with a known vulnerability, acme-incidents, package-lock.json',
      'Medium: baip-fixture-merge@3.10.1: Dependency with a known vulnerability, acme-incidents, package-lock.json',
      'Medium: baip-fixture-watcher@2.3.3: Dependency with a known vulnerability, acme-incidents, package-lock.json',
      'Low: baip-fixture-mkdir@0.5.1: Dependency with a known vulnerability, acme-incidents, package-lock.json',
    ]);
    const deprecated = items('Deprecated dependency');
    expect(deprecated).toEqual([
      {
        heading: 'baip-fixture-legacy-http@1.9.3: Deprecated dependency',
        name: 'Medium: baip-fixture-legacy-http@1.9.3: Deprecated dependency, acme-incidents, package-lock.json',
      },
      {
        heading: 'baip-fixture-mkdir@0.5.1: Deprecated dependency',
        name: 'Low: baip-fixture-mkdir@0.5.1: Deprecated dependency, acme-incidents, package-lock.json',
      },
    ]);
    // Every other finding is called by its title alone, as before.
    const unchecked = items('Some packages of the npm lockfiles were not checked');
    expect(unchecked).toEqual([
      {
        heading: 'Some packages of the npm lockfiles were not checked',
        name: 'Info: Some packages of the npm lockfiles were not checked, acme-incidents',
      },
    ]);
    // Over the whole report: the eight findings of the two package rules, and no other.
    const shown = [...document.querySelectorAll('ui5-li-custom .finding-header ui5-title')].map(
      (title) => title.textContent,
    );
    const expected = projectSample.findings.map((finding) => {
      const evidence = finding.evidence as Record<string, unknown>;
      return finding.id === 'DEP_KNOWN_CVE' || finding.id === 'DEP_DEPRECATED'
        ? `${String(evidence.package)}@${String(evidence.version)}: ${finding.title}`
        : finding.title;
    });
    expect([...shown].sort()).toEqual([...expected].sort());
    expect(
      expected.filter((heading, index) => heading !== projectSample.findings[index]!.title),
    ).toHaveLength(8);
  });

  it('calls a finding by its title alone when it is not about one package version', () => {
    const [known] = projectSample.findings.filter((f) => f.id === 'DEP_KNOWN_CVE');
    const finding = known as unknown as Finding;
    expect(findingHeading(finding)).toBe(
      '@baip-fixture/odata@3.1.0: Dependency with a known vulnerability',
    );
    // A package rule whose evidence does not name both as text: nothing is made up.
    for (const evidence of [
      { ...finding.evidence, package: undefined },
      { ...finding.evidence, version: null },
      { ...finding.evidence, package: 7 },
      { ...finding.evidence, version: ['3.1.0'] },
      {},
    ]) {
      expect(findingHeading({ ...finding, evidence })).toBe(finding.title);
    }
    // Another rule, whatever its evidence holds.
    expect(findingHeading({ ...finding, id: 'DEP_NOT_CHECKED' })).toBe(finding.title);
    expect(findingHeading({ ...finding, id: 'APP_IDLE' })).toBe(finding.title);
  });

  it('shows a deprecation without a message or a latest version: nothing is made up for them', async () => {
    const bare = structuredClone(projectSample);
    const finding = bare.findings.find((f) => f.id === 'DEP_DEPRECATED')!;
    // As a snapshot stores it for a version that was deprecated without a reason, of a package
    // whose latest version the registry does not name.
    Object.assign(finding.evidence, { message: '', latest: null });
    delete finding.location;
    embed(bare);
    renderAt('#/findings');
    await screen.findByText('srv/services.cds:4');
    const panel = document.querySelector<HTMLElement>(
      'ui5-panel[header-text="Deprecated dependency (2) · OWASP A03:2025"]',
    );
    const [first] = within(panel!).getAllByRole('article');
    const row = (key: string): string | null | undefined =>
      [...first!.querySelectorAll('dl.evidence > div')]
        .find((item) => item.querySelector('dt')?.textContent === key)
        ?.querySelector('dd')?.textContent;
    expect(row('subject')).toBe('baip-fixture-legacy-http@1.9.3');
    expect(row('message')).toBe('');
    expect(row('latest')).toBe('—');
    // Read from the installed tree of a deployed app: no file to point at.
    expect(first!.querySelector('code.finding-location')).toBeNull();
  });

  it('names the project when findings are filtered to it', async () => {
    embed(projectSample);
    renderAt('#/findings?app=project%3Aacme-incidents');
    expect(
      await screen.findByText(/Showing findings for project acme-incidents\./),
    ).toBeInTheDocument();
    expect(screen.getAllByRole('article')).toHaveLength(26);
  });

  it('lists projects without app-only columns or grouping', async () => {
    embed(projectSample);
    renderAt('#/apps');
    expect(await screen.findByText('Projects (1)')).toBeInTheDocument();
    expect(screen.queryByText('Group by')).toBeNull();
    expect(document.querySelector('ui5-tab[text="Projects"]')).not.toBeNull();
    expect(document.querySelector('ui5-tab[text="Apps"]')).toBeNull();
    expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(
      'Projects · acme-incidents',
    );
  });

  it('keeps the grouping toolbar and the Apps tab for a Cloud Foundry scan', async () => {
    embed(sample);
    renderAt('#/apps');
    expect(await screen.findByText('Apps (8)')).toBeInTheDocument();
    expect(screen.getByText('Group by')).toBeInTheDocument();
    expect(document.querySelector('ui5-tab[text="Apps"]')).not.toBeNull();
  });

  it('shows skipped checks on the overview', async () => {
    const withSkipped = structuredClone(sample);
    withSkipped.checks[1] = {
      ...withSkipped.checks[1]!,
      status: 'skipped',
      reason: 'insufficient role: needs SpaceAuditor',
      reasonCode: 'insufficient_role',
    } as (typeof withSkipped.checks)[number];
    withSkipped.summary.checksSkipped = 1;
    embed(withSkipped);
    renderAt('#/');
    expect(await screen.findByText(/1 check was skipped/)).toBeInTheDocument();
    expect(screen.getByText(/insufficient role: needs SpaceAuditor/)).toBeInTheDocument();
  });
});
