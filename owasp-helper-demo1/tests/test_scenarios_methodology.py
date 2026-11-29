from __future__ import annotations

import pytest

from app.tools.scenarios import generate_test_scenarios


def test_different_categories_have_distinct_testable_methodologies() -> None:
    access = generate_test_scenarios("A01:2021", 1)
    crypto = generate_test_scenarios("A02:2021", 1)
    assert access != crypto
    assert "role policy" in access.lower()
    assert "cryptographic" in crypto.lower()
    assert "role policy" not in crypto.lower()
    assert "testable hypothesis" in access.lower()
    assert "synthetic" in crypto.lower()


def test_2021_and_current_2025_category_ids_are_supported() -> None:
    old = generate_test_scenarios(" a03:2021 ", 1)
    current = generate_test_scenarios("a03:2025", 1)
    assert "A03:2021" in old and "Injection" in old
    assert "A03:2025" in current
    assert "2025 (current)" in current
    assert "supply chain" in generate_test_scenarios("A03:2025", 1).lower()
    for index in range(1, 11):
        assert f"A{index:02d}:2025" in generate_test_scenarios(f"A{index:02d}:2025", 1)


def test_count_bounds_and_invalid_category_are_rejected() -> None:
    assert "Invalid OWASP category" in generate_test_scenarios("A11:2021", 1)
    assert "Invalid OWASP category" in generate_test_scenarios("A01:2030", 1)
    for count in (0, 6, -1, True, 1.5, "2"):
        assert "Invalid scenario count" in generate_test_scenarios("A01:2025", count)
    assert generate_test_scenarios("A01:2021", 5).count("Scenario:") == 5


def test_each_scenario_emphasizes_authorization_safe_data_evidence_and_blocked_status() -> None:
    for category in ("A01:2021", "A03:2021", "A10:2025"):
        result = generate_test_scenarios(category, 1).lower()
        assert "written authorization" in result
        assert "synthetic" in result
        assert "expected evidence" in result
        assert "pass:" in result and "fail for review:" in result
        assert "not applicable / blocked" in result
        assert "wstg v4.2" in result
        assert "does not assert coverage or execution" in result


def test_access_check_explicitly_avoids_other_users_data() -> None:
    result = generate_test_scenarios("A01:2021", 1).lower()
    assert "do not access other users' data" in result
