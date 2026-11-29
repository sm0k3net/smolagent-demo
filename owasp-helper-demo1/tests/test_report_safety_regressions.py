from pathlib import Path

import pytest

from app.tools import report_tools as reports


@pytest.fixture(autouse=True)
def clean_report_state():
    reports._CURRENT_TASK_ID.set("report-safety-test")
    reports._CURRENT_PROJECT_ID.set(None)
    reports._REPORT_MODE_ENABLED.set(False)
    reports._CURRENT_REPORT_DATA.set({})
    reports._REPORT_ARTIFACTS.set([])
    yield
    reports._REPORT_MODE_ENABLED.set(False)
    reports._CURRENT_REPORT_DATA.set({})
    reports._REPORT_ARTIFACTS.set([])


def _finding_kwargs(severity):
    return dict(
        title="Test finding", severity=severity, description="Description",
        impact="Impact", remediation="Remediation",
        evidence=("Authorization: Bearer bearer-secret\n"
                  "Cookie: session=authorization-cookie; csrf=value\n"
                  '"access_token": "json-token-secret"'),
        steps_to_reproduce="Use Authorization: Bearer reproduction-secret for the test.",
        command_used='curl -H "Authorization: Bearer command-secret" https://example.test/',
    )


def test_explicit_evidence_is_redacted_on_ingestion():
    reports.enable_report_mode("Test", "https://example.test")
    result = reports.add_finding_to_report(**_finding_kwargs("hIgH"))
    finding = reports._CURRENT_REPORT_DATA["findings"][0]

    assert "added: [High]" in result
    assert finding["severity"] == "High"
    for secret in ("bearer-secret", "authorization-cookie", "json-token-secret"):
        assert secret not in finding["evidence"]
    assert finding["evidence"].count("[REDACTED]") >= 3


def test_reproduction_steps_and_command_are_redacted_on_ingestion():
    reports.enable_report_mode("Test", "https://example.test")
    reports.add_finding_to_report(**_finding_kwargs("Medium"))
    finding = reports._CURRENT_REPORT_DATA["findings"][0]

    assert "reproduction-secret" not in finding["steps_to_reproduce"]
    assert "command-secret" not in finding["command_used"]


@pytest.mark.parametrize(("raw", "expected"), [
    ("critical", "Critical"), ("HIGH", "High"), ("Medium", "Medium"),
    ("lOw", "Low"), ("info", "Info"),
])
def test_severity_is_canonicalized(raw, expected):
    reports.enable_report_mode("Test", "https://example.test")
    reports.add_finding_to_report(**_finding_kwargs(raw))
    assert reports._CURRENT_REPORT_DATA["findings"][0]["severity"] == expected


@pytest.mark.parametrize("invalid", ["urgent", "", "  ", None])
def test_invalid_or_missing_severity_is_rejected(invalid):
    reports.enable_report_mode("Test", "https://example.test")
    result = reports.add_finding_to_report(**_finding_kwargs(invalid))
    assert "Invalid severity" in result
    assert reports._CURRENT_REPORT_DATA["findings"] == []


def test_task_output_persistence_redacts_before_write(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    output = (
        "Authorization: Basic basic-secret\n"
        "Set-Cookie: session_id=cookie-secret\n"
        '"api_key": "json-key-secret"'
    )

    saved = reports.save_task_output_as_report(output, "scanner", "example.test")
    persisted = Path(saved).read_text(encoding="utf-8")

    for secret in ("basic-secret", "cookie-secret", "json-key-secret"):
        assert secret not in persisted
    assert persisted.count("[REDACTED]") >= 3
