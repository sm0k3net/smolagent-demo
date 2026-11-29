# OWASP Helper

OWASP Helper is an experimental self-hosted AI-assisted security assessment workspace built with FastAPI and `smolagents`. It provides a browser UI, chat/task tracking, optional reconnaissance and scanning tools, evidence handling, and report generation. It is an operator-controlled assistant—not an authorization system and not an official OWASP project.

> **Authorized use only.** Test only systems for which you have written authorization and a defined scope. Active scans can disrupt services or access sensitive data. Scope is not uniformly enforced across all network-capable tools. Prompts and warnings are not security boundaries; review every target/action and apply network egress controls.

## Screenshots

Captured from the running local app with an empty synthetic workspace; no target data is shown.

![OWASP Helper desktop UI](docs/screenshots/owasp-helper-desktop.png)

![OWASP Helper mobile UI at 390px](docs/screenshots/owasp-helper-mobile.png)

## Guides and examples

- [Installation and configuration](docs/INSTALL.md)
- [Usage and safe examples](docs/USAGE.md)
- [Assessment methodology and coverage](docs/ASSESSMENT-METHODOLOGY.md)
- [Security and deployment](docs/SECURITY.md)
- [Synthetic use cases and prompts](examples/USAGE-EXAMPLES.md)
- [Illustrative synthetic report](examples/sample-assessment-report.md)

## Standards and capability boundaries

OWASP Top 10:2025 is the current released Top 10 baseline; the scenario tool retains Top 10:2021 IDs for compatibility. OWASP identifies WSTG v4.2 as stable, with v5.0 in development. New category-specific scenarios include safe prerequisites and evidence criteria, but remain plans and do not establish execution or coverage. Consult [assessment methodology](docs/ASSESSMENT-METHODOLOGY.md) for sources and end-to-end workflow guidance.

Available tools vary by deployment. A UI entry does not guarantee an installed binary, working credentials, or external service. Phase flags and generated findings are not proof that a test ran. Report evidence redaction is best-effort; review exports for secrets and personal data.

## Requirements

- Python 3.10 or newer (Python 3.11/3.12 recommended), or Docker with Compose.
- An LLM API key: DeepSeek (default) or OpenRouter.
- Chromium for browser automation and PDF report generation. Scanner binaries are optional and must be installed separately unless using the full Docker image.
- Optional integrations (VirusTotal, Shodan, Hunter, SecurityTrails, HIBP, DefectDojo, Telegram, Slack, SearXNG, and PenDoc) require separate keys or services.

## Quick start: Linux and macOS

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

For DeepSeek, set:

```dotenv
LLM_PROVIDER=deepseek
DEEPSEEK_API_KEY=your-provider-key
# Optional; defaults to https://api.deepseek.com/v1
DEEPSEEK_API_BASE=https://api.deepseek.com/v1
```

For OpenRouter instead:

```dotenv
LLM_PROVIDER=openrouter
OPENROUTER_API_KEY=your-openrouter-key
```

Start from `owasp-helper-demo1/`:

```bash
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open <http://127.0.0.1:8000>. Stop the server with `Ctrl+C`.

## Windows PowerShell

```powershell
git clone https://github.com/sm0k3net/smolagent-demo.git
Set-Location smolagent-demo\owasp-helper-demo1
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e ".[dev]"
python -m playwright install chromium
Copy-Item .env.example .env
notepad .env
uvicorn app.main:app --host 127.0.0.1 --port 8000
```
If PowerShell prevents activation, use the environment's executable paths directly.

## Docker Compose

From `owasp-helper-demo1/`, configure `.env`, build, and start:

```bash
cp .env.example .env
# Edit .env: set LLM_PROVIDER, its matching provider key, APP_USERNAME, and APP_PASSWORD.
docker compose build
docker compose up -d
docker compose logs -f owasp-agent
```

Compose forwards `LLM_PROVIDER`, `DEEPSEEK_API_KEY`, `DEEPSEEK_API_BASE`, and `OPENROUTER_API_KEY`. It mounts `owasp-data` at `/app/data`, where task files, reports, notes, and memory are stored. That named volume survives `docker compose down`; `docker compose down --volumes` deletes it. The older `owasp-reports` and `owasp-screenshots` mounts are retained for compatibility and are not the primary `data/` storage path. Back up the data volume before upgrades or cleanup. App-local state and settings—including chat history, provider/API-key and database-connection settings, schedules/task chains, and custom context—are stored beside the application code, outside `owasp-data`; they may be lost when the container is replaced and can contain credentials, so handle them as sensitive and ephemeral unless separately protected.

Open <http://127.0.0.1:8000> and authenticate with the configured `APP_USERNAME` and `APP_PASSWORD`. Compose publishes host ports on loopback by default. To stop, use `docker compose down`.

To enable optional SearXNG, set `SEARXNG_BASE_URL=http://searxng:8080` in `.env` and start with `docker compose --profile with-searxng up -d`. From the app container, `searxng` is the service hostname; `localhost` refers to the app container itself. The optional search service is not required for core functionality.

`Dockerfile` builds the larger image with scanner tooling; `Dockerfile.lite` is a smaller alternative. Image bases, Go tools, and templates are not all pinned immutably; review them before production use. Never mount the Docker socket into the app container.

## Access control and safe deployment

The app does not implement user accounts or role-based authorization. Its API can manage provider keys, integrations, task history, reports, and scanner operations. The standalone server binds to loopback; inside Docker, it listens on container interfaces while Compose publishes host ports on loopback by default. When both `APP_USERNAME` and `APP_PASSWORD` are set, HTTP Basic authentication is required for non-health HTTP routes and WebSocket clients. Without credentials, only loopback clients are permitted. `/health` and `/api/health` are intentionally unauthenticated liveness probes.

Before remote exposure, set unique credentials in a private secret store, use HTTPS, restrict inbound networks, and do not trust arbitrary proxy-forwarded client addresses. Basic authentication is only a deployment gate, not multi-user authorization. Apply outbound egress restrictions to prevent access to cloud metadata and unrelated internal hosts. See [SECURITY.md](docs/SECURITY.md) before using real systems.

The application does not provide a uniform, code-enforced target-scope allowlist for every tool. Configure only authorized targets and review tool arguments. Changing Docker's loopback host-port mapping is an explicit operator decision requiring the controls above.

## Safe sample workflows

Use [`examples/USAGE-EXAMPLES.md`](examples/USAGE-EXAMPLES.md) with the synthetic [captured HTTP response](examples/captured-response.txt) and [role/resource matrix](examples/access-control-matrix.csv). The [sample report](examples/sample-assessment-report.md) is explicitly marked illustrative and records no live testing.

## Configuration reference

| Variable | Purpose |
| --- | --- |
| `LLM_PROVIDER` | `deepseek` (default) or `openrouter` |
| `DEEPSEEK_API_KEY` | DeepSeek credential |
| `DEEPSEEK_API_BASE` | Optional DeepSeek-compatible API base URL |
| `OPENROUTER_API_KEY` | OpenRouter credential when selected |
| `SEARXNG_BASE_URL` | Optional SearXNG endpoint; Compose service URL is `http://searxng:8080` |
| `VIRUSTOTAL_API_KEY`, `SHODAN_API_KEY`, `HUNTER_API_KEY`, `SECURITYTRAILS_API_KEY`, `WHOISXML_API_KEY`, `HIBP_API_KEY`, `WPSCAN_API_TOKEN` | Optional provider credentials |
| `DEFECTDOJO_BASE_URL`, `DEFECTDOJO_API_KEY`, `DEFECTDOJO_VERIFY_SSL` | DefectDojo settings; keep verification enabled |
| `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` | Optional Telegram integration |
| `SLACK_WEBHOOK_URL`, `SLACK_BOT_TOKEN`, `SLACK_APP_TOKEN`, `SLACK_CHANNEL` | Optional Slack integration |
| `PENDOC_API_TOKEN`, `PENDOC_BASE_URL` | Optional PenDoc integration |
| `APP_USERNAME`, `APP_PASSWORD` | Set together for non-loopback access |
| `HOST`, `PORT` | Bind address and port; defaults are loopback and `8000` |
| `PROMPT_PATH`, `AGENT_MAX_STEPS` | Optional prompt and agent step limits |

`.env.example` contains placeholders, not credentials. Never paste secrets into issues or commit them. Revoke and rotate any exposed credential with its provider.

## Optional scanner tools

Local scanner availability depends on OS, PATH, permissions, credentials, and configuration. Examples include `nmap`, `nikto`, `dirb`, `gobuster`, `nuclei`, `subfinder`, `httpx`, `ffuf`, `sqlmap`, `whatweb`, `testssl.sh`, and OWASP ZAP. Install each from its official source. Start with one low-impact check and review target and impact. A listed tool is not evidence that it is installed or scoped.

## How to use

1. Obtain written authorization and set scope, exclusions, window, allowed techniques, rate limits, and stop conditions.
2. For product familiarization, use the supplied synthetic examples and explicitly ask the assistant to avoid browsing and network tools.
3. For an approved engagement, describe only the bounded objective and scope; inspect any proposed target/tool/arguments before use.
4. Keep planned, blocked, unavailable, not-applicable, not-run, and observed checks distinct. Record evidence and confidence; never treat a phase flag as proof.
5. Review scope, severity rationale, redaction, report content, and limitations before export or sharing.

See [USAGE.md](docs/USAGE.md) and [ASSESSMENT-METHODOLOGY.md](docs/ASSESSMENT-METHODOLOGY.md) for full instructions.

## Development and tests

```bash
pip install -e ".[dev]"
pytest -q
python -m compileall -q app tests scripts
```

For responsive UI and keyboard smoke testing, start the local server and run:

```bash
python -m playwright install chromium
python scripts/smoke_responsive_ui.py --base-url http://127.0.0.1:8000
```

The browser smoke uses synthetic scanner state and sends no scan request. It checks 320px, 390px, 768px, 820px, and 1440px viewports and saves screenshots in `docs/screenshots/`. Automated tests cover selected behaviors only; they do not certify integrations, scanner behavior, scope enforcement, or overall security.

## Troubleshooting

- **Provider errors:** check `LLM_PROVIDER`, the matching key, account status, and base URL; never share secrets in logs.
- **Browser/PDF errors:** install Chromium with `python -m playwright install chromium`; on Linux, install its supported OS dependencies.
- **Scanner unavailable:** check `command -v <tool>` or `Get-Command <tool>`, PATH, credentials, and permissions.
- **Port conflict:** set another `PORT` and adjust Compose mapping while preserving loopback by default.
- **Container cannot reach SearXNG:** verify `SEARXNG_BASE_URL=http://searxng:8080` and the `with-searxng` profile; do not disable TLS verification as a workaround.

## Project status and license

This is an experimental self-hosted security-assessment assistant. Scanner coverage, provider APIs, model availability, and report quality vary by environment. It is not a certified penetration-testing product or a substitute for qualified security review. See [LICENSE](LICENSE) for terms.
