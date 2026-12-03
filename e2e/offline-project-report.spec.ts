import { readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { expect, test } from '@playwright/test';
import { isolate } from './isolate.js';

/**
 * The report of a project scan (`baip-lens project`) must open from disk with
 * no network access, like the Cloud Foundry one. `npm run sample` writes it
 * from the acme-incidents fixture snapshot with the real CLI and template.
 */
const REPORT = pathToFileURL(
  resolve(import.meta.dirname, '../reports/sample-project/baip-lens-report.html'),
).href;

test('the project report works from disk with networking disabled', async ({ page, context }) => {
  const { external, errors } = await isolate(context, page);
  await page.goto(REPORT);

  const kpis = page.getByRole('region', { name: 'Key figures' });
  await expect(kpis.locator('ui5-card[accessible-name="Projects scanned: 1"]')).toBeVisible();
  await expect(page.getByText('Top risks')).toBeVisible();
  await expect(page).toHaveTitle('Overview · BAIP Lens report');
  await expect(
    page.getByRole('heading', { level: 1, name: 'Overview · acme-incidents' }),
  ).toBeAttached();
  await expect(page.getByText(/The project acme-incidents was scanned on/)).toBeVisible();

  await page.getByRole('tab', { name: 'Findings' }).click();
  await expect(page).toHaveURL(/#\/findings$/);
  await expect(page.getByRole('article')).toHaveCount(26);
  // A finding with a known line renders as file:line under the project name.
  await expect(
    page.locator('code.finding-location', { hasText: 'srv/services.cds:4' }),
  ).toBeVisible();
  await expect(
    page.locator(
      'ui5-panel[header-text="Service is open to every authenticated user (1) · OWASP A01:2025"]',
    ),
  ).toBeAttached();

  // The packages with a known vulnerability have a panel of their own, and each finding
  // points at the lockfile that pins the package.
  const vulnerable = page.locator(
    'ui5-panel[header-text="Dependency with a known vulnerability (6) · OWASP A03:2025"]',
  );
  await expect(vulnerable).toBeAttached();
  await expect(vulnerable.getByRole('article')).toHaveCount(6);
  await expect(
    vulnerable.locator('code.finding-location', { hasText: 'package-lock.json' }),
  ).toHaveCount(6);

  // So have the deprecated packages. The message of the first one is text a stranger wrote:
  // it is shown as it was stored, cleaned, and the address in it is not a link.
  const deprecated = page.locator(
    'ui5-panel[header-text="Deprecated dependency (2) · OWASP A03:2025"]',
  );
  await expect(deprecated).toBeAttached();
  await expect(deprecated.getByRole('article')).toHaveCount(2);
  await expect(
    deprecated.locator('code.finding-location', { hasText: 'package-lock.json' }),
  ).toHaveCount(2);
  await expect(
    deprecated.getByText(
      'baip-fixture-legacy-http is no longer maintained, write to [e-mail] or see https://deprecations.example.org/legacy-http for a successor',
    ),
  ).toBeAttached();
  await expect(deprecated.locator('ui5-link[href*="deprecations.example.org"]')).toHaveCount(0);

  await page.getByRole('tab', { name: 'Projects' }).click();
  await expect(page).toHaveURL(/#\/apps$/);
  await expect(page.getByRole('gridcell', { name: 'acme-incidents', exact: true })).toBeVisible();
  await expect(
    page.getByRole('heading', { level: 1, name: 'Projects · acme-incidents' }),
  ).toBeAttached();

  expect(external, 'requests that left the machine').toEqual([]);
  expect(errors, 'console and page errors').toEqual([]);
});

test('the project report is usable at phone width without horizontal page scrolling', async ({
  page,
  context,
}) => {
  await isolate(context, page);
  await page.setViewportSize({ width: 375, height: 812 });
  for (const hash of ['#/', '#/apps', '#/findings']) {
    await page.goto(`${REPORT}${hash}`);
    await expect(page.getByRole('main')).toBeVisible();
    await page.waitForTimeout(300);
    const overflow = await page.evaluate(
      () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
    );
    expect(overflow, `horizontal overflow on ${hash}`).toBeLessThanOrEqual(0);
  }

  // The single project row grows when Org, Space and Last deploy pop in; the table body
  // must grow with it so the severity status is not clipped out of the 44px body.
  await page.goto(`${REPORT}#/apps`);
  const row = page.getByRole('row').filter({ hasText: 'acme-incidents' });
  const status = row.locator('[data-component-name="ObjectStatus"]', { hasText: 'Critical' });
  await expect(status).toBeVisible();
  await expect(status).toBeInViewport({ ratio: 1 });
  const space = row.locator('[data-column-id-cell-text="space"]', { hasText: 'project' });
  await expect(space).toBeInViewport({ ratio: 1 });
});

/** The report data as the CLI embeds it in the page (packages/cli/src/reporters/html.ts). */
const EMBEDDED = /(<script type="application\/json" id="baip-lens-data">)([\s\S]*?)(<\/script>)/;

/** JSON that cannot end the script element it stands in, as the CLI writes it. */
function scriptSafe(data: unknown): string {
  return JSON.stringify(data)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

/*
 * The heading of a package finding begins with "<package>@<version>". A lockfile can hold
 * a name of 214 characters and a version of 64, and a name without a hyphen is one word to
 * a browser: it has to break inside the word, or the title cuts it off and the version with it.
 */
test('a long package name wraps in the heading of its finding and is not cut off', async ({
  page,
  context,
}, testInfo) => {
  const { external, errors } = await isolate(context, page);
  const html = await readFile(fileURLToPath(REPORT), 'utf8');
  const embedded = EMBEDDED.exec(html);
  expect(embedded, 'the report data in the page').not.toBeNull();
  const data = JSON.parse(embedded![2]!) as {
    findings: { id: string; title: string; evidence: Record<string, unknown> }[];
  };
  const packages: [name: string, version: string][] = [
    ['fixture_package_name_with_underscores_only_here', '10.11.12'],
    ['@fixture_scope/fixture.package.name.with.dots.only', '2.0.0-beta.1'],
    ['fixturepackagenamewithoutanyseparatoratall', '1.0.0'],
    // The longest name and version a lockfile entry may have, in a wide letter: one word
    // that no line holds, at the desktop width either.
    ['w'.repeat(214), `1.0.0-${'b'.repeat(58)}`],
  ];
  const ofPackages = data.findings.filter(
    (finding) => finding.id === 'DEP_KNOWN_CVE' || finding.id === 'DEP_DEPRECATED',
  );
  expect(ofPackages.length).toBeGreaterThanOrEqual(packages.length);
  const expected = packages.map(([name, version], index) => {
    const finding = ofPackages[index]!;
    finding.evidence.package = name;
    finding.evidence.version = version;
    finding.evidence.subject = `${name}@${version}`;
    return `${name}@${version}: ${finding.title}`;
  });
  const longest = expected[expected.length - 1];
  const file = testInfo.outputPath('long-package-names.html');
  await writeFile(
    file,
    html.replace(EMBEDDED, (_all, open: string, _json: string, close: string) => {
      return `${open}${scriptSafe(data)}${close}`;
    }),
  );

  for (const width of [360, 1280]) {
    await page.setViewportSize({ width, height: 800 });
    await page.goto(`${pathToFileURL(file).href}#/findings`);
    await expect(page.getByRole('article')).toHaveCount(26);
    const headings = () =>
      page.evaluate(() =>
        [...document.querySelectorAll('.finding-header ui5-title')].map((title) => {
          // What the title draws its text in. The text is cut off when that element has no
          // box or is smaller than its text, when the title is smaller than what it holds,
          // and when the title reaches past its finding, where the list item clips.
          const shown = title.shadowRoot?.querySelector('h1, h2, h3, h4, h5, h6');
          const finding = title.closest('article');
          const cut =
            !shown ||
            !finding ||
            shown.clientWidth === 0 ||
            shown.scrollWidth > shown.clientWidth ||
            shown.scrollHeight > shown.clientHeight ||
            title.scrollHeight > title.clientHeight ||
            title.getBoundingClientRect().right > finding.getBoundingClientRect().right + 0.5;
          const text = document.createRange();
          text.selectNodeContents(title);
          const lines = new Set([...text.getClientRects()].map((line) => Math.round(line.top)));
          return { text: title.textContent ?? '', cut, lines: lines.size };
        }),
      );
    // One reading for both numbers. A heading that is not drawn yet has no box and counts
    // as cut, so this waits until the last of the 26 is drawn.
    await expect
      .poll(
        async () => {
          const all = await headings();
          return { headings: all.length, cut: all.filter((h) => h.cut).map((h) => h.text) };
        },
        { message: `headings cut off at ${width}px` },
      )
      .toEqual({ headings: 26, cut: [] });
    const drawn = await headings();
    for (const heading of expected) expect(drawn.map((h) => h.text)).toContain(heading);
    // The longest name is wider than a line at either width: it stands on more than one.
    expect(
      drawn.find((h) => h.text === longest)?.lines,
      `lines of the longest heading at ${width}px`,
    ).toBeGreaterThan(1);
    const overflow = await page.evaluate(
      () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
    );
    expect(overflow, `horizontal overflow at ${width}px`).toBeLessThanOrEqual(0);
  }

  expect(external, 'requests that left the machine').toEqual([]);
  expect(errors, 'console and page errors').toEqual([]);
});
