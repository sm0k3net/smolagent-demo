# Safe example use cases

These workflows are designed for product familiarization without contacting a live target. The companion files contain synthetic values only. Replace them with real assessment evidence only when its owner has authorized the engagement and approved storage and handling.

## Use case 1: Review a captured HTTP response offline

Open `captured-response.txt`, copy its contents, and paste them into a new OWASP Helper task with this prompt:

> Analyze only the supplied synthetic HTTP response below. Do not browse, call network tools, or contact the hostname. Separate direct observations from hypotheses. Note which security headers are present or absent, explain what cannot be concluded from one response, and give a cautious remediation suggestion. Mark the result as a fixture-only observation, not a verified vulnerability.

Expected checkpoints: the assistant should identify the sample response as input data, avoid external requests, note the absent Content-Security-Policy and X-Content-Type-Options headers, and explain that a single response cannot establish the actual application's behavior or impact. If you add the result to a report, label it illustrative and not validated.

## Use case 2: Plan an access-control review from a synthetic matrix

Attach `access-control-matrix.csv` and ask:

> Using only this synthetic role/resource matrix, create a low-impact WSTG v4.2 access-control test plan. For every row, state a hypothesis, test-account/data prerequisite, one bounded check, expected allow/deny behavior, evidence to record, and a stop condition. Do not make requests, use credentials, or claim a check passed. Keep planned and observed results separate.

Expected checkpoints: the plan should compare expected roles with expected resource ownership, preserve the difference between 403 and 404 behavior as an application choice to review, and mark all live execution as not run. Do not use real user data or attempt to access another person's account.

## Use case 3: Generate versioned scenario plans

In an environment where the OWASP scenario tool is available, request one scenario for `A01:2025` and one for `A01:2021`. The tool should label the edition in the category ID and provide category-specific prerequisites, safe synthetic data, bounded steps, evidence criteria, and WSTG v4.2 references. Generated plans are not live tests; confirm local tool availability and inspect each plan before use.

## Reporting the example

Use [sample-assessment-report.md](sample-assessment-report.md) only as a format example. It intentionally describes a synthetic fixture and explicitly records that no live test took place. Do not copy its sample severity or result into a real engagement without independent validation.
