#!/usr/bin/env python3
"""Run safe, local-only responsive and keyboard smoke checks for OWASP Helper.

Start the app first, then run:
  python scripts/smoke_responsive_ui.py --base-url http://127.0.0.1:8000

The scanner record used by the interaction checks is synthetic and is never sent to
any scanner or external target. Screenshots contain only the local application UI.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from playwright.sync_api import sync_playwright


VIEWPORTS = {
    "small-mobile": (320, 740),
    "mobile": (390, 844),
    "tablet": (768, 1024),
    "tablet-portrait": (820, 1180),
    "desktop": (1440, 1000),
}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:8000")
    parser.add_argument(
        "--screenshots-dir",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "docs" / "screenshots",
    )
    args = parser.parse_args()
    args.screenshots_dir.mkdir(parents=True, exist_ok=True)
    failures: list[str] = []

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        page = browser.new_page()
        page.set_viewport_size({"width": 320, "height": 740})
        response = page.goto(args.base_url, wait_until="domcontentloaded", timeout=30_000)
        if response is None or response.status >= 400:
            failures.append(f"app returned {response.status if response else 'no response'}")
            browser.close()
            print(f"FAIL: {failures[0]}")
            return 1
        for name, (width, height) in VIEWPORTS.items():
            page.set_viewport_size({"width": width, "height": height})
            page.wait_for_timeout(350)
            metrics = page.evaluate(
                """() => ({
                  viewport: window.innerWidth,
                  documentWidth: document.documentElement.scrollWidth,
                  bodyWidth: document.body.scrollWidth,
                  composer: Boolean(document.querySelector('#message-input')),
                  sendButton: Boolean(document.querySelector('#send-btn')),
                  title: document.title
                })"""
            )
            print(f"{name}: {json.dumps(metrics, sort_keys=True)}")
            if metrics["documentWidth"] > width:
                failures.append(f"{name}: document overflows horizontally ({metrics['documentWidth']} > {width})")
            if not metrics["composer"] or not metrics["sendButton"]:
                failures.append(f"{name}: composer or send control is missing")
            if "OWASP Helper" not in metrics["title"]:
                failures.append(f"{name}: page title is not branded OWASP Helper")
            page.screenshot(
                path=str(args.screenshots_dir / f"owasp-helper-{name}.png"),
                full_page=True,
            )

        page.set_viewport_size({"width": 390, "height": 844})
        page.evaluate(
            """() => {
              // The scanner panel is normally inside a project dashboard. Move it into an
              // isolated, visible fixture so keyboard controls can be tested without a project.
              const fixture = document.createElement('section');
              fixture.id = 'synthetic-scanner-ui-fixture';
              fixture.style.cssText = 'position:fixed;inset:0 auto auto 0;width:390px;max-height:80vh;overflow:auto;z-index:10000;background:#152033;padding:12px';
              const panel = document.getElementById('scanners-db-content');
              const modal = document.getElementById('scan-result-modal');
              panel.style.display = 'block';
              fixture.append(panel, modal);
              document.body.append(fixture);
              renderScannersDb({
                total_scans: 1,
                pending_validations: 0,
                scan_groups: {
                  nmap: [{
                    scan_id: 'synthetic-sample-1',
                    target: 'example.invalid (synthetic sample)',
                    findings_count: 1
                  }]
                }
              });
              window.fetch = async () => new Response(JSON.stringify({
                scan_id: 'synthetic-sample-1',
                target: 'example.invalid (synthetic sample)',
                raw_output: 'Synthetic sample output. No scan was run.'
              }), {status: 200, headers: {'Content-Type': 'application/json'}});
            }"""
        )
        group = page.locator(".scanner-group-header")
        group.focus()
        if page.evaluate("document.activeElement !== document.querySelector('.scanner-group-header')"):
            failures.append("scanner group header cannot receive keyboard focus")
        page.keyboard.press("Enter")
        if group.get_attribute("aria-expanded") != "true":
            failures.append("scanner group does not expose its expanded state")
        page.keyboard.press("Tab")
        if page.evaluate("document.activeElement !== document.querySelector('.scanner-item')"):
            failures.append("expanded scanner result is not reachable by keyboard")
        page.keyboard.press("Enter")
        dialog = page.locator('#scan-result-modal [role="dialog"]')
        try:
            page.locator("#scan-result-modal.active").wait_for(timeout=2_000)
        except Exception:
            failures.append("scanner result did not open from the keyboard")
        else:
            if dialog.get_attribute("aria-modal") != "true":
                failures.append("scan result dialog is not modal")
            if dialog.get_attribute("aria-labelledby") != "scan-modal-title-text":
                failures.append("scan result dialog has no associated title")
            page.keyboard.press("Escape")
            if page.locator("#scan-result-modal.active").count():
                failures.append("Escape did not close the scan result dialog")
            if page.evaluate("document.activeElement !== document.querySelector('.scanner-item')"):
                failures.append("closing the result dialog did not restore focus")

        browser.close()

    if failures:
        for failure in failures:
            print(f"FAIL: {failure}")
        return 1
    print("PASS: responsive widths, synthetic scanner navigation, dialog semantics and keyboard dismissal")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
