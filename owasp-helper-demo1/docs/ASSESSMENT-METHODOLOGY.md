# Assessment methodology and coverage

This guide establishes a repeatable, evidence-led workflow for OWASP Helper. It supplements the app's task and report features; it does not turn prompts, phase flags, or generated scenarios into proof that a test ran.

## Reference baselines

As checked on 2026-11-29, OWASP identifies Web Security Testing Guide (WSTG) v4.2 as the stable release and v5.0 as in development. Use the versioned v4.2 identifiers in repeatable plans; the unversioned `latest` site may change as v5.0 develops. OWASP Top 10:2025 is the current released Top 10 edition. NIST SP 800-115 remains a useful technical-testing process reference for planning, conducting tests, analyzing results, and developing mitigations. [1] [2] [3] [4] [5] [6]

The Top 10:2025 categories are A01 Broken Access Control, A02 Security Misconfiguration, A03 Software Supply Chain Failures, A04 Cryptographic Failures, A05 Injection, A06 Insecure Design, A07 Authentication Failures, A08 Software or Data Integrity Failures, A09 Security Logging and Alerting Failures, and A10 Mishandling of Exceptional Conditions. [4] [5]

## End-to-end workflow

1. **Authorize and bound the engagement.** Record the authorizing party, assets and URL paths in scope, exclusions, test window, accounts and data approved for use, permitted techniques, request/rate limits, stop conditions, emergency contacts, and evidence-retention rules. If any are missing, remain in planning or use supplied offline evidence; do not infer permission from a target string or a model response.
2. **Set objectives and coverage.** Identify what decisions the assessment should support and what WSTG activities fit the system: requirements/policy review, design and threat-model review, code review where available, dynamic testing, and CI checks. WSTG describes these as complementary testing activities rather than one scanner pass. [3]
3. **Inventory and review passively.** Confirm the asset inventory and architecture from approved documentation and supplied data. Label third-party intelligence as provider-sourced, time-sensitive, and potentially incomplete. Separate observations from verified weaknesses.
4. **Choose low-impact checks first.** Build a short test plan from the objective and observed application surface. For each check, write a hypothesis, preconditions, test-owned account or synthetic data, a bounded procedure, expected pass/fail evidence, and a stop condition. Use the category-specific scenario tool as a planning aid, not as an execution or coverage report.
5. **Run only approved checks.** Before each active tool call, verify the exact target, method, arguments, impact, and rate against the rules of engagement. Prefer one controlled request at a time and test accounts over real user data. Do not run exploit attempts, destructive actions, credential guessing, or data extraction unless separately and explicitly authorized; this repository does not uniformly enforce target scope in every tool.
6. **Validate and correlate.** Reproduce a candidate safely with the minimum request needed. Distinguish tool output from analyst confirmation, deduplicate related observations, record confidence and limitations, and do not raise severity solely because a scanner or agent labels it high.
7. **Preserve evidence carefully.** Record the in-scope asset, timestamp, method, sanitized request/response excerpt, result, source, and reviewer. Minimize personal or secret data. Keep raw artifacts in approved storage with restricted access and retention. Sensitive-data redaction is best-effort and does not guarantee removal of every secret or personal datum.
8. **Review and report.** Have a second reviewer challenge the evidence, severity rationale, scope, coverage gaps, remediation, and report claims. Make the report's coverage and exclusions explicit. Do not describe a planned, blocked, unavailable, or untested check as completed.
9. **Remediate and retest.** Retest only the approved change and affected path. Link the retest to the original evidence and record the remaining risk. Close the engagement according to its retention and deletion agreement.

## Coverage language

Use specific outcomes for every planned check: **observed** (with evidence), **not observed** (with evidence and limits), **blocked** (why), **not applicable** (why), **not run** (why), or **tool unavailable**. State whether evidence came from a supplied capture, a local fixture, passive provider data, source review, or an authorized live test. App phases and generated reports summarize workflow state; they do not independently verify that underlying tests executed.

## Safe example workflows

See [the synthetic use cases and prompts](../examples/USAGE-EXAMPLES.md), [the captured-response fixture](../examples/captured-response.txt), [the role/resource matrix](../examples/access-control-matrix.csv), and the [illustrative sample report](../examples/sample-assessment-report.md). These examples use reserved or fictional values and are not evidence about a real system.

## Implementation boundary

OWASP Helper can generate structured plans and reports, and exposes optional active tools whose availability depends on the deployment. It does not provide a uniform, code-enforced authorized-target allowlist across all network-capable tools. Tool selection, prompts, and scanner warnings are not security boundaries. Keep the app isolated, apply egress controls, and independently review every target and action. Report exports and local session data may contain sensitive content; redaction is best-effort.

## References

[1]: https://owasp.org/projects/web-security-testing-guide "OWASP Web Security Testing Guide project"
[2]: https://owasp.org/www-project-web-security-testing-guide/latest/ "OWASP Web Security Testing Guide latest content"
[3]: https://owasp.org/www-project-web-security-testing-guide/latest/03-The_OWASP_Testing_Framework/0-The_Web_Security_Testing_Framework "OWASP WSTG testing framework"
[4]: https://owasp.org/Top10/2025/ "OWASP Top 10 2025"
[5]: https://owasp.org/www-project-top-ten/ "OWASP Top 10 project"
[6]: https://csrc.nist.gov/pubs/sp/800/115/final "NIST SP 800-115"
