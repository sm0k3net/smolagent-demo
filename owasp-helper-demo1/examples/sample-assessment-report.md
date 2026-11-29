# Illustrative assessment report — synthetic fixture only

> **Training sample.** This report is fictional and uses the reserved hostname `example.invalid`. No live system was tested, no network request was sent, and no vulnerability was confirmed. Do not present this file as an actual security assessment.

## Engagement record

**Objective:** demonstrate report structure for an offline HTTP-response review.

**Scope:** the contents of `examples/captured-response.txt` only. The hostname is a label in the fixture, not an authorized test target.

**Exclusions:** live network testing, authentication, access-control execution, source-code review, TLS testing, exploitation, production data, and third-party services.

**Method:** manual offline inspection of the supplied synthetic text. Reference baselines: OWASP WSTG v4.2 identifiers and OWASP Top 10:2025. No scanner was run.

## Executive summary

The supplied fixture contains a sample HTTP response with `X-Frame-Options`, `Referrer-Policy`, and `Cache-Control: no-store`. It does not show `Content-Security-Policy` or `X-Content-Type-Options`. Because this is one incomplete synthetic response, that observation does not establish that a real application is missing those controls or is vulnerable. No confirmed findings are reported.

## Illustrative observation

**ID:** OBS-SYN-001

**Title:** Two response headers are not shown in the fixture

**Severity:** Informational observation — not a validated finding
**Status:** Fixture-only; no live retest

**Evidence:** The sample text includes an explicit note that `Content-Security-Policy` and `X-Content-Type-Options` are not present in this synthetic fixture. The fixture is not a raw network capture.

**Assessment:** A real application should be reviewed across representative routes and content types. Header absence from this file alone does not establish risk, exploitability, scope, or impact.

**Suggested follow-up:** If an authorized operator later supplies representative captured responses, compare intended policy with observed behavior. Choose a Content Security Policy that matches the application's actual scripts and embedding requirements; do not copy a generic policy without testing it.

**Mapping:** Potentially relevant to OWASP Top 10:2025 A02 Security Misconfiguration. Mapping is tentative and does not establish a defect.

## Coverage record

- Offline inspection of the supplied fixture: **observed**, using synthetic text only.
- Header behavior on a running application: **not run**.
- Authentication, authorization, session handling, input validation, TLS, business logic, and server configuration: **not run**.
- Active scanning and exploitation: **excluded**.
- Scanner availability: **not applicable** to this fixture-only example.

## Limitations and handling

No live target was identified or contacted. The fixture contains no credentials, personal data, or real hostnames. The example must be regenerated and independently reviewed before use in an actual engagement. Reports and evidence from real assessments should be restricted, sanitized, retained only as agreed, and reviewed before sharing.
