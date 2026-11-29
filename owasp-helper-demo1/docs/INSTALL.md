# Installation guide

Run commands from the `owasp-helper-demo1` directory unless noted. See the [application README](../README.md) for requirements and provider configuration.

## Local Python install

1. Install Python 3.10+ and Git. Python 3.11 or 3.12 is recommended.
2. Clone the repository and enter the app directory:

   ```bash
   git clone https://github.com/sm0k3net/smolagent-demo.git
   cd smolagent-demo/owasp-helper-demo1
   ```

3. Create and activate a virtual environment:

   ```bash
   python3 -m venv .venv
   . .venv/bin/activate
   ```

   On Windows PowerShell, use `py -3 -m venv .venv` and `\.venv\Scripts\Activate.ps1`.

4. Install dependencies and Chromium:

   ```bash
   python -m pip install --upgrade pip
   pip install -e ".[dev]"
   python -m playwright install chromium
   ```

   Linux may require browser libraries; use Playwright's official system dependency guidance for your distribution.

5. Copy `.env.example` to `.env` and set one provider. DeepSeek is the default (`LLM_PROVIDER=deepseek` with `DEEPSEEK_API_KEY`). For OpenRouter, use `LLM_PROVIDER=openrouter` and `OPENROUTER_API_KEY`. Keep `.env` private.
6. Start the app with `uvicorn app.main:app --host 127.0.0.1 --port 8000`, then open <http://127.0.0.1:8000>.

## Docker Compose

Install Docker Engine/Desktop with the Compose plugin. From this directory, configure `.env` with the selected model provider and matching key. For non-loopback/container access, also set both `APP_USERNAME` and `APP_PASSWORD` to strong private values. Build and start:

```bash
docker compose config
docker compose build
docker compose up -d
docker compose ps
curl --fail http://127.0.0.1:8000/health
```

The host port is bound to loopback by default. Follow logs with `docker compose logs -f owasp-agent`; stop with `docker compose down`.

Compose passes `LLM_PROVIDER`, `DEEPSEEK_API_KEY`, `DEEPSEEK_API_BASE`, and `OPENROUTER_API_KEY` into the app container. It mounts the named `owasp-data` volume at `/app/data`, which stores task files, reports, notes, and memory. This volume survives `docker compose down`; `docker compose down --volumes` deletes it. Back it up before destructive cleanup. The legacy `owasp-reports` and `owasp-screenshots` mounts are retained for compatibility but are not the main application `data/` path. App-local state and settings—including chat history, provider/API-key and database-connection settings, schedules/task chains, and custom context—are outside `owasp-data`; they may be lost when the container is replaced and can contain credentials, so handle them as sensitive and ephemeral unless separately protected.

To enable the optional SearXNG service, set `SEARXNG_BASE_URL=http://searxng:8080` in `.env` and run:

```bash
docker compose --profile with-searxng up -d
```

Use the Compose service name `searxng` from inside the app container; `localhost` points back to the app container. The host-facing SearXNG port is loopback-bound. This service is optional and not required for core usage.

The full Docker image includes more scanner tools and is larger. The lite image omits many scanners. External images, packages, and templates are not all pinned immutably; review them before production deployment. Never mount the Docker socket into the app container.

## Optional scanner installation

Install each scanner from its official, trusted source and verify its executable is on `PATH`. The `scripts/setup_wsl.sh` helper is not an all-in-one installer; inspect it before use. Never install tools dynamically from untrusted agent output. A configured UI entry does not prove that the executable or credentials are available.

## Verify the install

- Open the UI and check `/health`; it should report a healthy service.
- Configure a provider and send a harmless informational prompt before using tools.
- Run `pytest -q` from this directory for automated regression tests.
- For responsive UI, keyboard navigation, and screenshots, keep the local server running and execute:

  ```bash
  python scripts/smoke_responsive_ui.py --base-url http://127.0.0.1:8000
  ```

  The script needs Playwright Chromium. It tests 320px, 390px, 768px, 820px, and 1440px viewports, inserts only a synthetic scanner record in the browser, and does not run any scanner. It saves sanitized UI screenshots under `docs/screenshots/`.
- Try browser automation or PDF export only after installing Chromium.

## Common issues

- **Missing provider key:** verify `LLM_PROVIDER` and its matching key in `.env`, then restart the process/container.
- **Playwright cannot launch:** install Chromium and the required OS libraries for your platform.
- **Scanner unavailable:** check `command -v scanner-name` or `Get-Command scanner-name`, PATH, credentials, and permissions.
- **Port is busy:** choose another `PORT` and preserve a loopback host mapping unless remote access has been reviewed.
- **No access from another machine:** remote access is restricted without `APP_USERNAME` and `APP_PASSWORD`; use HTTPS.
- **SearXNG not reachable from the app:** confirm the profile is running and use `http://searxng:8080`, not `localhost`.
- **Container state missing:** confirm the `owasp-data` volume is attached and was not removed with `docker compose down --volumes`; app-local chat/settings files are outside that volume.
