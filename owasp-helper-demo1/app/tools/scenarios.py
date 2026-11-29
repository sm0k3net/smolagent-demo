from __future__ import annotations

from smolagents import tool
from app.knowledge.owasp_top10_2021 import OWASP_TOP10_2021

# Hypothesis, prerequisites, bounded steps, evidence criteria, blocked condition, WSTG v4.2 IDs.
_METHODS = {
"access": ("A documented role is denied an operation unavailable to it.", "Written authorization; two approved test roles; disposable synthetic record; documented role policy.", "Compare documented permissions for the two roles.\nUse the approved interface for the same read-only synthetic-record operation as each role; do not enumerate identifiers; do not access other users' data.\nCompare observed decisions with policy; record the request and redacted response evidence.", "Pass: each role gets exactly its documented access. Fail for review: an approved role receives access the policy denies. Record the policy and evidence; do not attempt escalation.", "If roles, policy, or synthetic data are unavailable, mark not applicable/blocked; do not guess endpoints or use real users.", ("WSTG-ATHZ-02", "WSTG-ATHZ-03")),
"crypto": ("Synthetic sensitive data is protected by documented cryptographic controls in storage and/or transport.", "Written authorization; synthetic non-secret data; documented data flow and cryptographic requirements; approved configuration evidence.", "Review the documented data flow and approved settings for the synthetic data.\nCompare transport/storage protection with requirements without intercepting third-party traffic or retrieving secrets.\nRecord redacted configuration evidence; do not attempt decryption or key recovery.", "Pass: settings/evidence meet the documented requirement. Fail for review: an in-scope path lacks a required control or uses a prohibited setting. This alone does not prove exposure.", "Without requirements, approved evidence, or test environment, mark not applicable/blocked; do not handle production secrets.", ("WSTG-CRYP-01", "WSTG-CRYP-03")),
"injection": ("Benign boundary input is treated as data and cannot alter the documented operation.", "Written authorization; approved isolated environment; synthetic inputs; documented harmless validation boundary.", "Use the approved interface and synthetic data.\nSubmit ordinary valid/invalid boundary values defined by the specification; no exploit strings, shell syntax, or database operators.\nObserve validation and errors one request at a time; preserve redacted input/output and stop on unexpected behavior.", "Pass: inputs are handled as specified without unintended operation or sensitive detail. Fail for review: benign input violates policy or reveals unexpected implementation detail; do not exploit.", "Without safe test environment, specification, or synthetic field, mark not applicable/blocked; do not probe live services or improvise payloads.", ("WSTG-INPV-01", "WSTG-INPV-05", "WSTG-ERRH-01")),
"design": ("The documented workflow enforces its invariants across allowed and disallowed state transitions.", "Written authorization; approved test environment; documented workflow/invariants; disposable synthetic record.", "Select one documented invariant.\nWalk the allowed transition using the approved interface and synthetic record.\nCheck the documented denial path using supported operations only; do not bypass controls.\nRecord before/after state and compare with the invariant.", "Pass: allowed transition succeeds and disallowed transition is rejected without state change. Fail for review: unsupported state or invariant violation; stop without pursuing impact.", "Without documented rules or disposable record, mark not applicable/blocked; do not change real records or infer endpoints.", ("WSTG-BUSL-01", "WSTG-BUSL-02")),
"misconfig": ("In-scope settings match the approved security baseline.", "Written authorization; asset scope; approved baseline or expected settings; read-only approved configuration/response evidence.", "Compare approved configuration/response evidence with the baseline.\nCheck only documented settings such as security headers, debug/error disclosure, and enabled features.\nDo not scan, change configuration, or request undocumented paths. Record setting, expected/observed value, and redacted evidence.", "Pass: reviewed settings match baseline. Fail for review: a specific in-scope deviation or unintended disclosure is evidenced. Absence of observation is not proof of security.", "Without a baseline or approved evidence, mark not applicable/blocked; do not guess settings or run scans.", ("WSTG-CONF-01", "WSTG-CONF-06", "WSTG-CONF-07")),
"components": ("In-scope components are identifiable and supported under the organization's lifecycle policy.", "Written authorization; approved inventory/SBOM; support policy; no external scanning or exploit validation.", "Review supplied inventory and deployment documentation.\nMatch component names/versions to approved lifecycle records.\nRecord component/version and source of status; escalate unsupported or unidentified entries to owner review.", "Pass: identified components are supported or have approved exception. Fail for review: an in-scope component is unsupported, untracked, or lacks owner decision. This does not establish exploitability.", "Without approved inventory or lifecycle source, mark not applicable/blocked; do not fingerprint or scan external systems.", ("WSTG-INFO-08", "WSTG-INFO-02")),
"auth": ("The approved authentication flow applies documented identity-verification rules to test-owned accounts.", "Written authorization; test-owned accounts without real user data; authentication policy; approved environment.", "Review the documented login/recovery flow and policy.\nUsing only the test-owned account, perform normal documented sign-in/sign-out.\nCheck prompts and account state against policy; do not guess passwords, automate attempts, or test others' accounts. Record redacted observations.", "Pass: observed behavior matches policy. Fail for review: a documented required control is absent or test account reaches unexpected state; do not try to gain access.", "Without test-owned accounts, policy, or authorization, mark not applicable/blocked; do not test real credentials or another account's recovery.", ("WSTG-ATHN-01", "WSTG-ATHN-03", "WSTG-ATHN-06")),
"integrity": ("The approved update/import workflow verifies provenance and integrity for an approved synthetic artifact.", "Written authorization; isolated approved environment; harmless approved artifact; documented verification requirements.", "Review documented verification controls/configuration.\nIn the isolated environment use only the approved benign synthetic artifact.\nObserve normal workflow verification status; do not alter software, forge signatures, or introduce untrusted code. Preserve redacted evidence.", "Pass: approved artifact is verified and status reported as policy requires. Fail for review: required verification is absent. This is not a malicious-artifact execution test.", "Without isolation, approved artifact, or policy, mark not applicable/blocked; do not upload untrusted files or modify production.", ("WSTG-CONF-09", "WSTG-BUSL-06")),
"logging": ("A designated benign test event creates the documented audit record and alert.", "Written authorization; test-owned account; agreed non-sensitive event; documented logging expectations; monitoring owner.", "Agree on one benign event with monitoring owner.\nPerform only that approved event with synthetic data in test environment.\nAsk owner to verify the corresponding record/alert in approved console. Record time, expected/observed fields, and redacted evidence.", "Pass: owner confirms expected record/alert, fields, and timing. Fail for review: event is missing or materially incomplete; coordinate follow-up rather than generating more events.", "Without owner, approved event, or authorized log access, mark not applicable/blocked; do not create noisy events or inspect unrelated logs.", ("WSTG-ATHN-04", "WSTG-ERRH-01")),
"ssrf": ("A feature accepting a remote-resource reference restricts it to owner-approved destinations.", "Written authorization; documented feature/allowlist; isolated environment; owner-provided benign mock only.", "Review the documented destination policy/configuration.\nIf explicitly approved, submit one owner-provided mock reference through the documented interface and confirm the mock receives it.\nNever supply arbitrary, internal, metadata, or third-party destinations. Record redacted evidence and owner confirmation.", "Pass: only the documented mock/approved destination is reached. Fail for review: owner-confirmed behavior permits an undocumented destination. Do not probe for reachable services.", "Without an isolated mock and explicit destination scope, mark not applicable/blocked; do not perform live SSRF probing.", ("WSTG-INPV-19", "WSTG-CLNT-07")),
"supply": ("The supply-chain process records provenance and approval for an approved build artifact.", "Written authorization; approved inventory/build records; documented provenance and release policy.", "Review approved build provenance, dependency inventory, and release approval.\nCompare recorded source, version, and integrity metadata with release policy.\nVerify approvals with responsible owner; do not download, replace, or execute artifacts. Record discrepancies without secrets.", "Pass: provenance and approvals are traceable and meet policy. Fail for review: required metadata, integrity evidence, or approval is absent/inconsistent. Does not claim artifact safety or execute code.", "Without approved records or policy, mark not applicable/blocked; do not fetch unknown artifacts or modify pipeline.", ("WSTG-CONF-09", "WSTG-INFO-08")),
"exception": ("A documented benign exceptional condition is handled without sensitive disclosure or partial synthetic state change.", "Written authorization; approved environment; documented error behavior; disposable synthetic input/record.", "Use the approved interface for one documented benign validation/exception condition with synthetic input.\nObserve response and synthetic record state.\nCompare with error-handling/rollback expectations; do not induce exhaustion or repeat. Record redacted response/state and stop.", "Pass: response is appropriately generic and synthetic state is consistent. Fail for review: sensitive implementation detail appears or state is inconsistent; do not exploit or escalate.", "Without documented benign condition or disposable record, mark not applicable/blocked; do not invent failures or disrupt service.", ("WSTG-ERRH-01", "WSTG-ERRH-02", "WSTG-BUSL-04")),
}

_2021_METHOD = dict(zip((f"A{i:02d}:2021" for i in range(1, 11)), ("access", "crypto", "injection", "design", "misconfig", "components", "auth", "integrity", "logging", "ssrf")))
_2025_CATEGORIES = {
"A01:2025": ("Broken Access Control", "access"), "A02:2025": ("Security Misconfiguration", "misconfig"),
"A03:2025": ("Software Supply Chain Failures", "supply"), "A04:2025": ("Cryptographic Failures", "crypto"),
"A05:2025": ("Injection", "injection"), "A06:2025": ("Insecure Design", "design"),
"A07:2025": ("Authentication Failures", "auth"), "A08:2025": ("Software or Data Integrity Failures", "integrity"),
"A09:2025": ("Security Logging and Alerting Failures", "logging"), "A10:2025": ("Mishandling of Exceptional Conditions", "exception"),
}
_2021_CATEGORIES = {str(item["id"]).upper(): item for item in OWASP_TOP10_2021}


@tool
def generate_test_scenarios(owasp_id: str, count: int = 3) -> str:
    """Generate bounded safe scenarios for OWASP Top 10 2021 and 2025.

    Args:
        owasp_id: Versioned category ID such as A01:2021 or A01:2025.
        count: Number of scenarios to generate (1 through 5).
    Returns:
        Category-specific plans requiring authorization, synthetic data, and evidence.
    """
    invalid = "Invalid OWASP category. Use an ID from OWASP Top 10:2021 or OWASP Top 10:2025."
    if not isinstance(owasp_id, str):
        return invalid
    category_id = owasp_id.strip().upper()
    if category_id in _2021_CATEGORIES:
        name = _2021_CATEGORIES[category_id].get("name", category_id)
        method_key, version = _2021_METHOD[category_id], "2021"
    elif category_id in _2025_CATEGORIES:
        name, method_key = _2025_CATEGORIES[category_id]
        version = "2025 (current)"
    else:
        return invalid
    if isinstance(count, bool) or not isinstance(count, int) or not 1 <= count <= 5:
        return "Invalid scenario count. Choose an integer from 1 through 5."
    hypothesis, prereq, steps, expected, blocked, refs = _METHODS[method_key]
    result = []
    for i in range(1, count + 1):
        safe_steps = "\n".join("- " + line for line in steps.splitlines())
        result.append(
            f"Scenario: {category_id} Test #{i}: {name}\nOWASP Top 10 version: {version}\n"
            f"Testable Hypothesis: {hypothesis}\nPrerequisites / Synthetic Test Data: {prereq}\n"
            "Bounded Safe Steps:\n- Confirm written authorization, in-scope assets, test window, and prohibited actions.\n"
            f"{safe_steps}\nExpected Evidence and Pass/Fail Distinction: {expected}\n"
            f"Not Applicable / Blocked: {blocked}\nReferences: OWASP WSTG v4.2 {', '.join(refs)}\n"
            "Scope note: planning guidance only; it does not assert coverage or execution."
        )
    return "\n\n".join(result)
