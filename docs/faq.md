# Frequently asked questions

Evaluating BAIP Lens for a company? The [due diligence page](due-diligence.md) goes deeper on safety, data, AI-assisted development, supply chain, licensing and maintenance.

### Is it safe to run with my production login?

BAIP Lens only reads. To your Cloud Foundry API and its log cache the HTTP client can send `GET` requests and nothing else; the one exception in your landscape is the login request to your own UAA server. A project scan (`baip-lens project`) also asks two public services, `api.osv.dev` and `registry.npmjs.org`, about the public npm packages of the project (see [What leaves my machine?](#what-leaves-my-machine)): a `POST` with the names and versions as a query to the first, `GET` requests to both, and no credential to either. All of this is enforced in one file (`packages/cli/src/net/allowlist.ts`) and covered by tests that try every other method and fail if one gets through. For a Cloud Foundry scan the Space Auditor role, which is read-only, is all it needs; `baip-lens project --cf` reads the files of a deployed app over SSH and needs Space Developer, which is not a read-only role, though the scan itself only reads ([permissions.md](permissions.md)). A public [security review](security-review.md) and a [disclosure policy](../SECURITY.md) exist for the same reason you are asking.

### Will SAP know I ran it?

Cloud Foundry logs API calls like any platform does, and your `GET` requests look like someone browsing the cockpit. BAIP Lens sends no telemetry to anyone, including its author. A Cloud Foundry scan talks to your own landscape and to nobody else. A project scan (`baip-lens project`, from the next release on) also asks two public services about open-source packages: OSV.dev for known vulnerabilities and the npm registry for deprecated versions. Those requests carry the names and versions of the public npm packages in your lockfiles and nothing else: no name of a private package, of the project, the app, the space or the org, and no credential. Lookups of end-of-life dates and of the SAPUI5 version list are planned for later rules and are not made yet.

### Does it change anything?

No. It cannot: non-`GET` requests to the Cloud Foundry API are refused before they are sent. One thing to know: with the optional `--deep` flag, reading environment variable **names** creates an audit event in your landscape (`audit.app.environment_variables.show`). Guided mode never uses `--deep`.

### Why does it need my login?

Because the Cloud Foundry API only answers people with a role. BAIP Lens uses your own identity, so it sees exactly what you see in the cockpit, no more. The one-time code you paste in guided mode works once, is exchanged for a session token held in memory, and is gone when the program ends. Nothing is written to disk except the report.

### What leaves my machine?

A Cloud Foundry scan sends requests to your CF API, its login server and its log cache only (the log cache to see when each app last served a request; `--no-traffic-check` leaves it out). From the next release on, a project scan (`baip-lens project`) also sends the names and versions of the public npm packages in your lockfiles to `api.osv.dev`, to learn their known vulnerabilities, and to `registry.npmjs.org`, the registry they were installed from, to learn which of them are deprecated; it says so before the first request, `--no-dependency-check` turns both off, and `--dependency-exclude` holds single packages or scopes back. A package from any other source (a company registry, git, a local folder) is counted and never named or sent. The rules of later releases add public version lookups at `endoflife.date` and `ui5.sap.com`; those hosts are already in the allow-list but are not contacted yet. The full list, with what is sent to each, is in [privacy.md](privacy.md). The HTML report itself carries a Content Security Policy with `connect-src 'none'`, so even the browser refuses to let it connect anywhere.

### It says my role is insufficient. What now?

You can see the org but not the spaces, or a check was skipped. Ask your administrator for **Space Auditor** on the spaces you want to scan; [permissions.md](permissions.md#asking-for-the-role) has the text to send. Skipped checks are listed in the HTML, JSON and SARIF reports (the CSV files list findings and apps only) so that "nothing found" is not mistaken for "nothing checked".

### Can I share the report?

Yes, it is one file that works without a network. It contains your org, space, app and route names, so treat it like any internal document. A `--redact` option that replaces those names with stable placeholders is planned for a later release (see the [roadmap](roadmap.md)) so that screenshots can be shared publicly.

### Is this an SAP product?

No. BAIP Lens is an independent open-source project (Apache-2.0). It is not affiliated with, endorsed by or sponsored by SAP SE. "SAP", "SAP BTP" and "SAPUI5" are trademarks of SAP SE, used only to describe compatibility.

### I am a developer. Do I have to use the wizard?

No. `baip-lens scan --api <url> --org <name>` does the same without questions, reads your cf CLI session or `BAIP_LENS_ACCESS_TOKEN`, and has `--fail-on` for CI. `baip-lens project --path <dir>` checks a local CAP or MTA project folder without any login. In 0.3.1 it makes no request at all; from the next release on it looks the public npm packages of the project's lockfiles up on OSV.dev and the npm registry, unless you pass `--no-dependency-check`. See the [README](../README.md#commands).

### What does it cost?

Nothing, now and later. If it saves your team an afternoon, the repository has a Sponsor button; sponsorship never influences what the tool reports.
