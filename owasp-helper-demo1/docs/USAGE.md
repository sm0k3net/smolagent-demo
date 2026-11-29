# Usage guide

OWASP Helper is an operator-assist workspace. It does not prove authorization or enforce a uniform target allowlist across every network-capable tool. Keep product familiarization offline and synthetic; only use active tools for a written, approved engagement.

## Before an assessment

Obtain written authorization and record the exact assets and paths in scope, exclusions, test window, allowed techniques, test accounts/data, rate limits, stop conditions, emergency contacts, and evidence-retention rules. Keep the application on loopback or an isolated host, use least-privilege credentials, and apply network egress controls. If these conditions are incomplete, remain in planning or analyze supplied evidence offline.

For the methodology baseline, use versioned OWASP WSTG v4.2 references (v5.0 is in development) and OWASP Top 10:2025 category IDs. The scenario tool also accepts legacy Top 10:2021 IDs. See [ASSESSMENT-METHODOLOGY.md](ASSESSMENT-METHODOLOGY.md) for sources and process detail.

## Safe product familiarization

The repository includes synthetic inputs that do not require a live target:

- Attach [`examples/captured-response.txt`](../examples/captured-response.txt) and ask for an offline review of what is directly observable versus uncertain. Explicitly say not to browse or call network tools.
- Attach [`examples/access-control-matrix.csv`](../examples/access-control-matrix.csv) and request a planned role/resource review using the fictional rows only. Do not submit credentials or request live access.
- Compare the result with the [`examples/sample-assessment-report.md`](../examples/sample-assessment-report.md), which states that no live test was performed.

Exact prompts and expected checkpoints are in [`examples/USAGE-EXAMPLES.md`](../examples/USAGE-EXAMPLES.md). The examples are fixtures, not evidence about a real application.

## Running an approved task

Describe a bounded objective and only the approved scope. Start with supplied documentation, passive information, or a narrow low-impact check where appropriate. Before each active tool call, independently verify the resolved target, tool, arguments, expected traffic, and exclusions against the rules of engagement. Do not assume that an agent prompt, the task title, a tool description, or a phase label constrains network access.

Build a short plan around the observed attack surface. Each check should state the hypothesis, prerequisites, authorized test identity/data, one bounded procedure, expected evidence for both pass and fail, and a stop condition. Category-specific generated scenarios are planning suggestions; they are not executed tests and do not establish coverage.

Stop immediately if a request leaves scope, the target behaves unexpectedly, sensitive data appears, service stability changes, or a rate/window limit is reached. Do not run destructive actions, credential guessing, exploitation, or data extraction unless they are separately and explicitly authorized and reviewed.

## Evidence and findings

For each observation, distinguish the input source (supplied capture, local fixture, passive provider data, source review, or authorized live test). Record the affected in-scope asset, timestamp, minimal sanitized evidence, procedure, outcome, confidence, and reviewer. Avoid unnecessary personal data, credentials, session cookies, and large raw outputs. Redaction is best-effort; check every generated file before it is stored or shared.

Use explicit coverage language:

- **Observed**: evidence supports the stated observation.
- **Not observed**: the bounded check ran but found no matching evidence; state its limits.
- **Blocked**: the check could not proceed and why.
- **Not applicable**: explain why it does not apply.
- **Not run**: no execution took place.
- **Tool unavailable**: a required binary, provider, or configuration was missing.

A phase flag, generated plan, agent narrative, or finding record is not proof that a test actually ran. Correlate outputs, deduplicate candidate findings, and manually validate any claim before assigning a final severity. Severity must reflect justified likelihood and impact, not a scanner label alone.

## Reporting and closure

Before export, check that the report matches the source records and scope. Verify each finding's evidence, status, severity rationale, impact, remediation, confidence, and limitations. Ensure the executive summary does not imply untested areas were covered. Review for credentials, cookies, personal data, and misleading links/content. Share only through approved channels.

After remediation, retest only the authorized change and affected path. Record the new evidence and residual risk. Apply the agreed retention/deletion schedule to task data, notes, reports, screenshots, backups, and integration settings.

## Stop and preserve state

Stop a local server with `Ctrl+C`; stop Compose with `docker compose down`. The Compose `owasp-data` volume persists `/app/data` task, report, notes, and memory state across ordinary container recreation. `docker compose down --volumes` deletes named volumes. App-local settings and state—including chat history, provider/API-key and database-connection settings, schedules/task chains, and custom context—are outside that mount, may be lost when the container is replaced, and can contain credentials. Handle them as sensitive and ephemeral unless separately protected. Do not treat local files or Docker volumes as encrypted storage.
