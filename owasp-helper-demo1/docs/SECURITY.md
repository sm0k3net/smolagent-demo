# Security notes

## Trust model

OWASP Helper is an experimental, single-operator assessment workspace. It has no multi-user roles or authorization workflow and does **not** enforce a uniform authorized-target allowlist across every network-capable tool. Active scanner wrappers, HTTP helpers, browser automation, and delegated agents can contact caller-supplied destinations. A prompt, scenario plan, or warning is not an enforcement boundary. A mistaken or manipulated tool call can still reach a system outside the intended engagement.

## Network access

The standalone server defaults to loopback. Docker Compose publishes host ports on loopback by default while the app listens on its container interface. When both `APP_USERNAME` and `APP_PASSWORD` are set, HTTP Basic authentication is required for non-health routes and WebSocket clients; health endpoints are intentionally unauthenticated. Basic authentication is not multi-user authorization, rate limiting, or a substitute for TLS. For remote use, configure strong credentials, HTTPS at a trusted proxy, inbound restrictions, and do not trust arbitrary forwarded client-IP headers.

Docker Compose host ports are loopback-published by default. Do not change this without a security review, firewall restrictions, HTTPS, strong credentials, and network isolation. A container is not a sandbox against a malicious target if it has broad network access.

## Network and integrations

Optional integrations may send prompts, findings, scan data, or credentials to external providers. Enable only approved integrations, verify destination hostnames and TLS settings, use minimum-privilege credentials, and restrict notification recipients. Do not disable certificate verification in production.

## Scanning and egress

Use only written-authorized assets. Confirm the exact target, resolved host/address, paths, tool, method, flags, request rate, timing window, and stop condition before any active test. Keep the service on loopback or an isolated host/container, and use host/container firewall and egress rules to restrict internal networks, cloud metadata endpoints, and unrelated destinations. Do not expose the application directly to the public internet. Scope controls and human review remain operational responsibilities until a tested, uniform policy exists in code.

## Evidence, reports, and retention

Prompts, task state, notes, memory, screenshots, scan output, integration settings, and reports can contain sensitive information. Restrict file, volume, backup, and log access. Define a retention/deletion schedule and keep only evidence needed for the engagement. Local JSON files and Docker volumes are not encrypted storage.

Report helpers apply best-effort redaction to auto-captured output, explicitly attached finding evidence, reproduction steps, command strings, and task-output report files. Tests cover representative credential patterns, not every format. This is not a complete data-loss-prevention system: other persistence paths, unfamiliar token formats, personal data, secrets in screenshots, and generated exports may remain sensitive. Review every report and artifact before storing or sharing it; use synthetic data for examples.

In Docker Compose, `owasp-data` persists `/app/data` task, report, note, and memory files. `docker compose down --volumes` deletes named volumes. App-local state and settings—including chat history, provider/API-key and database-connection settings, schedules/task chains, and custom context—are outside that mount, may be ephemeral, and can contain credentials. Protect these files separately if they must survive container replacement. Back up only the data needed, protect it, and verify restoration in a separate test environment.

## Deployment checklist

- Keep host access loopback-bound unless remote access is explicitly designed and reviewed.
- Use strong private credentials and HTTPS for any non-loopback access.
- Restrict inbound access, outbound egress, host permissions, and container resources.
- Do not mount the Docker socket or sensitive host directories.
- Use minimum-privilege API keys and rotate any credential that may have been exposed.
- Keep TLS verification enabled for provider integrations.
- Back up required data and define retention/deletion controls.
- Review dependencies, base images, scanner binaries, templates, and generated reports before production use.
- Obtain written authorization and record exclusions, test windows, permitted techniques, rate limits, and stop conditions before each assessment.
- Review and independently validate findings; phase flags and generated agent output do not prove tests ran.

## Vulnerability reporting

Do not publish exploit details, credentials, private target data, or customer reports in public issues. Contact the repository maintainer privately with a concise reproduction and affected commit. Rotate any credential included in the report immediately.
