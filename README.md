# OWASP Helper

OWASP Helper is an experimental, self-hosted AI-assisted security-assessment workspace in `owasp-helper-demo1/`. It combines a FastAPI browser UI, chat and task tracking, optional reconnaissance/scanner integrations, evidence handling, and HTML/Markdown/PDF report generation. It is not an official OWASP project, a certified penetration-testing product, or an authorization system.

> **Authorized use only.** Test only assets covered by written permission and explicit scope. Active scanners can disrupt services or access sensitive systems. This application does **not** enforce an authorized-target allowlist uniformly across every network-capable tool. A prompt or warning is not a security boundary. Review every target/action and apply host/container egress controls.

## UI preview

The screenshots below were captured from the running local app using a synthetic, empty workspace; they contain no live target data.

![OWASP Helper desktop workspace at 1440px](owasp-helper-demo1/docs/screenshots/owasp-helper-desktop.png)

![OWASP Helper mobile workspace at 390px](owasp-helper-demo1/docs/screenshots/owasp-helper-mobile.png)

## Guides and examples

- [Installation and configuration](owasp-helper-demo1/docs/INSTALL.md)
- [Usage and safe example workflows](owasp-helper-demo1/docs/USAGE.md)
- [Assessment methodology and coverage semantics](owasp-helper-demo1/docs/ASSESSMENT-METHODOLOGY.md)
- [Security, deployment, and operational precautions](owasp-helper-demo1/docs/SECURITY.md)
- [Application README](owasp-helper-demo1/README.md)
- [Agent capabilities and limitations](agent_description.md)
- [Synthetic use cases and prompts](owasp-helper-demo1/examples/USAGE-EXAMPLES.md)
- [Illustrative synthetic report](owasp-helper-demo1/examples/sample-assessment-report.md)

## Quick start

Local setup requires Python 3.10+, an LLM provider key, and Chromium for browser/PDF features. Scanner binaries and third-party integrations are optional.

```bash
git clone https://github.com/sm0k3net/smolagent-demo.git
cd smolagent-demo/owasp-helper-demo1
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
pip install -e ".[dev]"
python -m playwright install chromium
cp .env.example .env
```

Set `LLM_PROVIDER=deepseek` with `DEEPSEEK_API_KEY`, or select `LLM_PROVIDER=openrouter` with `OPENROUTER_API_KEY`, then start the server from `owasp-helper-demo1/`:

```bash
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open <http://127.0.0.1:8000>. For Windows, Docker Compose, storage, remote-access controls, and troubleshooting, see the [installation guide](owasp-helper-demo1/docs/INSTALL.md).

## What is included

- OWASP Top 10:2025 category IDs for new scenario planning, with legacy Top 10:2021 IDs retained for compatibility.
- Versioned WSTG v4.2 references and category-specific, bounded scenario plans; generated scenarios are plans, not test results.
- Offline analysis of supplied HTTP responses and optional browser/recon/scanner tools, whose availability depends on local binaries, credentials, and configuration.
- Task, notes, evidence, scan-output, and report workflows, including report evidence sanitization and severity validation.
- Responsive UI improvements and keyboard-operable scanner result controls.

OWASP identifies WSTG v4.2 as stable and v5.0 as in development; the unversioned `latest` pages may change. OWASP Top 10:2025 is the current released Top 10 baseline. See [assessment methodology](owasp-helper-demo1/docs/ASSESSMENT-METHODOLOGY.md) for exact sources and the process guidance.

A tool listed in the application is not proof that its binary, credentials, or external service are configured. A phase flag, plan, generated scenario, or finding does not prove that a test ran. Verify evidence independently. Redaction is best-effort and does not guarantee that all sensitive data is removed.

## Safe sample workflows

1. Analyze `owasp-helper-demo1/examples/captured-response.txt` as supplied offline data. Ask the assistant not to browse or call tools, and distinguish direct observations from hypotheses.
2. Attach `owasp-helper-demo1/examples/access-control-matrix.csv` and request a non-executing role/resource test plan using synthetic data.
3. Review the format in `owasp-helper-demo1/examples/sample-assessment-report.md`; it explicitly records that no live target was tested.

All samples use fictional/reserved values and are not evidence about real systems.

## Testing

From `owasp-helper-demo1/`:

```bash
pip install -e ".[dev]"
pytest -q
python -m compileall -q app tests scripts
python scripts/smoke_responsive_ui.py --base-url http://127.0.0.1:8000
```

The responsive smoke command requires a running local app and Playwright Chromium. It checks 320px, 390px, 768px, 820px, and 1440px widths and uses a synthetic scanner entry; no scan is issued. The automated suite covers selected unit and workflow behaviors, not every scanner, provider, or external integration.

## Deployment and project status

Keep the app bound to loopback unless remote access has been deliberately reviewed. For remote use, configure authentication, HTTPS, inbound restrictions, least privilege, resource limits, backups, retention, and outbound egress controls. Do not expose it directly to the public internet without a separate security review. Treat prompts, reports, screenshots, scan output, and credentials as sensitive.

OWASP Helper is an experimental operator-assist project. It can produce false positives, omit issues, or suggest unsafe actions if used without qualified human review. It does not replace formal rules of engagement, professional security review, or independent validation. See [`owasp-helper-demo1/LICENSE`](owasp-helper-demo1/LICENSE) for license terms.
