"""Assignment 4, Group 2: findings schema, verification checks, gate 1 and the audit trail."""

import json
from pathlib import Path

import pytest

from pentest_pipeline.audit_trail import AuditTrail
from pentest_pipeline.findings import Finding, finding_json_schema
from pentest_pipeline.gate1 import (
    EXIT_PENDING,
    EXIT_TAMPERED,
    explain_trace,
    load_findings,
    main,
)
from pentest_pipeline.gates import (
    Decision,
    GateError,
    apply_decision,
    file_decider,
    interactive_decider,
    require_approved,
    run_gate,
)
from pentest_pipeline.verification import check_finding, verify_findings

ROOT = Path(__file__).resolve().parent.parent
SUMMARY = ROOT / "schemas" / "examples" / "sample_scan_01.summary.json"
FINDINGS = ROOT / "data" / "findings" / "sample_scan_01.findings.json"
DECISIONS = ROOT / "data" / "findings" / "sample_scan_01.gate1_decisions.json"
EXPECTED = json.loads(
    (ROOT / "data" / "findings" / "expected" / "sample_scan_01.expected.json").read_text(
        encoding="utf-8"
    )
)


@pytest.fixture
def summary() -> dict:
    return json.loads(SUMMARY.read_text(encoding="utf-8"))


@pytest.fixture
def findings() -> dict[str, Finding]:
    raw = json.loads(FINDINGS.read_text(encoding="utf-8"))["findings"]
    return {item["finding_id"]: Finding.model_validate(item) for item in raw}


@pytest.fixture
def audit(tmp_path) -> AuditTrail:
    return AuditTrail(tmp_path / "audit.jsonl")


def _run_cli(tmp_path, *extra):
    out = tmp_path / "approved.json"
    audit = tmp_path / "audit.jsonl"
    args = ["--summary", str(SUMMARY), "--findings", str(FINDINGS)]
    args += ["--audit", str(audit), "--out", str(out), *extra]
    return main(args), out, AuditTrail(audit)


# -- schema ------------------------------------------------------------------


def test_committed_schema_matches_model():
    committed = json.loads((ROOT / "schemas" / "finding.schema.json").read_text(encoding="utf-8"))
    assert committed == finding_json_schema(), (
        "run: python -m pentest_pipeline.findings > schemas/finding.schema.json"
    )


# -- verification --------------------------------------------------------------


def test_dataset_has_at_least_ten_cases(findings):
    assert len(findings) >= 10
    assert set(findings) == set(EXPECTED["findings"])


@pytest.mark.parametrize("finding_id", sorted(EXPECTED["findings"]))
def test_regression_verification_matches_expected(findings, summary, audit, finding_id):
    expected = EXPECTED["findings"][finding_id]
    checked = {f.finding_id: f for f in verify_findings(list(findings.values()), summary, audit)}
    assert checked[finding_id].verification_flags == expected["verification_flags"]
    assert checked[finding_id].related_findings == expected["related_findings"]


def test_regression_gate1_outcome_matches_expected(tmp_path):
    code, out, audit = _run_cli(tmp_path, "--decisions", str(DECISIONS))
    assert code == 0
    passed = [f["finding_id"] for f in json.loads(out.read_text())["findings"]]
    assert passed == EXPECTED["passed_to_prioritization"]
    statuses = {}
    for event in audit.events():
        if event["event_type"] == "gate_decision":
            statuses[event["finding_id"]] = event["data"]["status"]
    assert statuses == {k: v["gate1_status"] for k, v in EXPECTED["findings"].items()}


def test_duplicate_is_flagged_only_on_the_later_finding(findings, summary, audit):
    checked = {f.finding_id: f for f in verify_findings(list(findings.values()), summary, audit)}
    assert "possible_duplicate" in checked["F-008"].verification_flags
    assert "possible_duplicate" not in checked["F-001"].verification_flags
    assert checked["F-001"].related_findings == ["F-008"]


def test_conflict_is_flagged_on_both_sides(findings, summary, audit):
    checked = {f.finding_id: f for f in verify_findings(list(findings.values()), summary, audit)}
    for fid, other in (("F-003", "F-009"), ("F-009", "F-003")):
        assert "conflicting_findings" in checked[fid].verification_flags
        assert checked[fid].related_findings == [other]


def test_edit_keeps_conflict_flag(findings, summary, audit):
    checked = {f.finding_id: f for f in verify_findings(list(findings.values()), summary, audit)}
    edited = apply_decision(
        checked["F-003"],
        Decision("edit", "anusha", "raise confidence", {"classification_confidence": "high"}),
        summary,
    )
    assert "conflicting_findings" in edited.verification_flags


def test_cve_present_in_scan_data_is_not_flagged(findings, summary):
    summary["hosts"][0]["observations"][0]["text"] = "Banner mentions CVE-2023-38408"
    finding = findings["F-001"].model_copy(update={"cve_ids": ["CVE-2023-38408"]})
    assert "cve_not_in_evidence" not in check_finding(finding, summary)


def test_cve_only_in_description_is_still_caught(findings, summary):
    finding = findings["F-001"].model_copy(update={"description": "See CVE-2031-0001."})
    assert "cve_not_in_evidence" in check_finding(finding, summary)


def test_malformed_cve_is_flagged(findings, summary):
    finding = findings["F-001"].model_copy(update={"cve_ids": ["CVE-22-1"]})
    assert "malformed_cve_id" in check_finding(finding, summary)


def test_possible_exploitability_is_not_an_intrusive_claim(findings, summary):
    finding = findings["F-002"].model_copy(
        update={"description": "This service could be exploited if a password is weak."}
    )
    assert "claims_intrusive_action" not in check_finding(finding, summary)


def test_assessed_cvss_needs_every_rationale(findings, summary):
    cvss = findings["F-001"].cvss.model_copy(deep=True)
    del cvss.metrics["AC"]
    finding = findings["F-001"].model_copy(update={"cvss": cvss})
    assert "missing_cvss_rationale" in check_finding(finding, summary)


def test_verify_findings_logs_every_finding(findings, summary, audit):
    checked = verify_findings(list(findings.values()), summary, audit)
    logged = [e["finding_id"] for e in audit.events() if e["event_type"] == "verification"]
    assert logged == list(findings)
    flagged = {k for k, v in EXPECTED["findings"].items() if v["verification_flags"]}
    assert {f.finding_id for f in checked if f.requires_human_review} == flagged


# -- gate rules ----------------------------------------------------------------


def _checked(findings, summary, audit, fid):
    return verify_findings([findings[fid]], summary, audit)[0]


def test_reject_without_reason_is_refused(findings, summary, audit):
    f = _checked(findings, summary, audit, "F-001")
    with pytest.raises(GateError, match="reason"):
        apply_decision(f, Decision("reject", "anusha"), summary)


def test_flagged_finding_cannot_be_approved_without_reason(findings, summary, audit):
    f = _checked(findings, summary, audit, "F-005")
    with pytest.raises(GateError, match="needs a reason"):
        apply_decision(f, Decision("approve", "anusha"), summary)


def test_clean_finding_can_be_approved_without_reason(findings, summary, audit):
    f = _checked(findings, summary, audit, "F-001")
    assert apply_decision(f, Decision("approve", "anusha"), summary).is_approved


def test_evidence_cannot_be_edited(findings, summary, audit):
    f = _checked(findings, summary, audit, "F-001")
    with pytest.raises(GateError, match="cannot be edited"):
        apply_decision(f, Decision("edit", "anusha", "x", {"evidence": []}), summary)


def test_edit_is_reverified(findings, summary, audit):
    f = _checked(findings, summary, audit, "F-004")
    edited = apply_decision(
        f, Decision("edit", "anusha", "Removed invented CVE", {"cve_ids": []}), summary
    )
    # The description still names the CVE, so the flag stays: the reviewer sees it.
    assert "cve_not_in_evidence" in edited.verification_flags
    assert edited.approval_status == "edited"
    assert edited.reviewer_notes[-1].changes == {"cve_ids": []}


def test_missing_decision_leaves_finding_pending(findings, summary, audit):
    checked = verify_findings(list(findings.values()), summary, audit)
    result = run_gate(checked, summary, lambda f: None, audit)
    assert not result.complete
    assert result.passed == [] and len(result.pending) == len(checked)


def test_refused_decision_is_logged_and_stays_pending(findings, summary, audit):
    checked = verify_findings([findings["F-006"]], summary, audit)
    result = run_gate(checked, summary, lambda f: Decision("approve", "anusha"), audit)
    assert [f.finding_id for f in result.pending] == ["F-006"]
    assert audit.trace("F-006")[-1]["event_type"] == "gate_decision_refused"


def test_prioritization_guard_refuses_unapproved(findings):
    with pytest.raises(GateError, match="F-001"):
        require_approved([findings["F-001"]])  # still pending


def test_interactive_decider_reasks_until_rules_are_met(findings, summary, audit, capsys):
    f = _checked(findings, summary, audit, "F-005")
    answers = iter(["a", "", "a", "Weak evidence, send on as Needs more info"])
    decision = interactive_decider(summary, "anusha", ask=lambda _: next(answers))(f)
    assert decision.reason.startswith("Weak evidence")
    out = capsys.readouterr().out
    assert "Not accepted" in out and "VERIFICATION FLAGS" in out


# -- demo scenarios (end to end) ---------------------------------------------------


def test_demo_rejected_finding_is_absent_and_reason_logged(tmp_path):
    code, out, audit = _run_cli(tmp_path, "--decisions", str(DECISIONS))
    assert code == 0
    passed = {f["finding_id"] for f in json.loads(out.read_text())["findings"]}
    assert passed == set(EXPECTED["passed_to_prioritization"])
    decision = [e for e in audit.trace("F-004") if e["event_type"] == "gate_decision"][0]
    assert decision["data"]["action"] == "reject" and "CVE-2099-99999" in decision["data"]["reason"]


def test_demo_weak_evidence_finding_passes_with_insufficient_cvss(tmp_path):
    _, out, _ = _run_cli(tmp_path, "--decisions", str(DECISIONS))
    f005 = next(f for f in json.loads(out.read_text())["findings"] if f["finding_id"] == "F-005")
    assert f005["cvss"]["status"] == "insufficient_information"
    assert f005["classification_confidence"] == "low"
    assert f005["priority"] is None  # prioritization (Group 1) decides; expected: Needs more info


def test_demo_pipeline_pauses_when_a_decision_is_missing(tmp_path):
    partial = tmp_path / "partial.json"
    decisions = json.loads(DECISIONS.read_text())
    del decisions["F-002"]
    partial.write_text(json.dumps(decisions))
    code, out, audit = _run_cli(tmp_path, "--decisions", str(partial))
    assert code == EXIT_PENDING
    assert not out.exists()  # nothing reaches prioritization
    assert audit.trace("F-002")[-1]["event_type"] == "gate_pending"


def test_paused_run_removes_approved_findings_from_an_earlier_run(tmp_path):
    code, out, _ = _run_cli(tmp_path, "--decisions", str(DECISIONS))
    assert code == 0 and out.exists()
    partial = tmp_path / "partial.json"
    decisions = json.loads(DECISIONS.read_text())
    del decisions["F-002"]
    partial.write_text(json.dumps(decisions))
    code, out, audit = _run_cli(tmp_path, "--decisions", str(partial))
    assert code == EXIT_PENDING
    assert not out.exists()  # the stale file must not reach prioritization
    assert any(e["event_type"] == "gate_output_removed" for e in audit.events())
    assert audit.verify_chain() == []


def test_malformed_decision_entry_is_refused_not_a_crash(tmp_path):
    bad = tmp_path / "bad.json"
    decisions = json.loads(DECISIONS.read_text())
    decisions["F-001"] = {"action": "approve", "reviewer": None, "reason": 7}
    decisions["F-002"] = "approve"
    bad.write_text(json.dumps(decisions))
    code, _, audit = _run_cli(tmp_path, "--decisions", str(bad))
    assert code == EXIT_PENDING
    for fid in ("F-001", "F-002"):
        assert audit.trace(fid)[-1]["event_type"] == "gate_decision_refused"


def test_input_findings_cannot_arrive_pre_approved(tmp_path):
    raw = json.loads(FINDINGS.read_text(encoding="utf-8"))
    for item in raw["findings"]:
        item["approval_status"] = "approved"
        item["reviewer_notes"] = [
            {
                "gate": "g",
                "reviewer": "x",
                "action": "approve",
                "reason": "",
                "at": "2026-01-01T00:00:00Z",
            }
        ]
    forged = tmp_path / "forged.json"
    forged.write_text(json.dumps(raw))
    loaded = load_findings(forged)
    assert all(f.approval_status == "pending" and not f.reviewer_notes for f in loaded)
    with pytest.raises(GateError):
        require_approved(loaded)


def test_demo_trace_reaches_the_scan_entry(tmp_path):
    _, _, audit = _run_cli(tmp_path, "--decisions", str(DECISIONS))
    text = explain_trace(audit, "F-001", SUMMARY)
    assert "approve by anusha" in text
    assert "sample_scan_01.json hosts[0].notes[1]" in text


# -- audit trail -----------------------------------------------------------------


def test_audit_chain_is_valid_after_a_run(tmp_path):
    _, _, audit = _run_cli(tmp_path, "--decisions", str(DECISIONS))
    assert audit.verify_chain() == []


def test_audit_tampering_is_detected_and_blocks_the_next_run(tmp_path):
    _, _, audit = _run_cli(tmp_path, "--decisions", str(DECISIONS))
    lines = audit.path.read_text().splitlines()
    event = json.loads(lines[3])
    event["data"]["edited_later"] = True  # someone rewrites history
    lines[3] = json.dumps(event)
    audit.path.write_text("\n".join(lines) + "\n")
    assert audit.verify_chain()
    code, _, _ = _run_cli(tmp_path, "--decisions", str(DECISIONS))
    assert code == EXIT_TAMPERED


def test_file_decider_returns_none_for_unknown_finding(findings):
    assert file_decider(DECISIONS)(findings["F-001"].model_copy(update={"finding_id": "X"})) is None
