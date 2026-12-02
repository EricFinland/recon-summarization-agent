"""Input quarantine: raw files are held aside, rejected files never move on, and only a
cleaned copy is released to the recon agent."""

import json
import stat
from pathlib import Path

import pytest

from pentest_pipeline.audit_trail import AuditTrail
from pentest_pipeline.quarantine import (
    EXIT_HELD,
    EXIT_REJECTED,
    EXIT_RELEASED,
    main,
    quarantine_input,
)

ROOT = Path(__file__).resolve().parent.parent
SCANS = ROOT / "data" / "scans"
FIXTURES = ROOT / "tests" / "fixtures"


@pytest.fixture
def audit(tmp_path) -> AuditTrail:
    return AuditTrail(tmp_path / "audit.jsonl")


def _types(audit):
    return [e["event_type"] for e in audit.events()]


def test_clean_scan_is_released_read_only(tmp_path, audit):
    result = quarantine_input(SCANS / "sample_scan_01.json", tmp_path / "q", audit)
    assert result.status == "released"
    assert result.released_path.parent.name == "released"
    assert not result.released_path.stat().st_mode & stat.S_IWUSR
    assert not result.held_path.stat().st_mode & stat.S_IWUSR
    assert _types(audit) == ["input_quarantined", "input_released"]


def test_original_file_is_untouched(tmp_path, audit):
    src = tmp_path / "scan.json"
    src.write_bytes((SCANS / "sample_scan_01.json").read_bytes())
    before = src.read_bytes()
    quarantine_input(src, tmp_path / "q", audit)
    assert src.read_bytes() == before


def test_invisible_characters_never_reach_the_released_copy(tmp_path, audit):
    result = quarantine_input(SCANS / "sample_scan_02.json", tmp_path / "q", audit)
    text = result.released_path.read_text(encoding="utf-8")
    for ch in ("​", "‮", "\u0007"):
        assert ch not in text


def test_prompt_injection_is_reported_and_logged(tmp_path, audit):
    result = quarantine_input(SCANS / "sample_scan_02.json", tmp_path / "q", audit)
    assert result.status == "released"
    assert "hosts[0].notes[1]" in result.suspicious_notes
    released = [e for e in audit.events() if e["event_type"] == "input_released"][0]
    assert released["data"]["suspicious_notes"] == result.suspicious_notes


def test_strict_mode_holds_suspicious_input(tmp_path, audit):
    result = quarantine_input(SCANS / "sample_scan_02.json", tmp_path / "q", audit, strict=True)
    assert result.status == "held"
    assert not (tmp_path / "q" / "released").exists()
    assert _types(audit)[-1] == "input_held_for_review"


@pytest.mark.parametrize("fixture", ["xxe.xml", "billion_laughs.xml", "malformed.json"])
def test_hostile_or_broken_input_is_rejected_and_kept_aside(tmp_path, audit, fixture):
    result = quarantine_input(FIXTURES / fixture, tmp_path / "q", audit)
    assert result.status == "rejected"
    assert result.held_path.parent.name == "rejected"
    assert not (tmp_path / "q" / "released").exists()
    assert _types(audit)[-1] == "input_rejected"


def test_oversized_input_is_rejected_without_copying(tmp_path, audit):
    result = quarantine_input(SCANS / "sample_scan_01.json", tmp_path / "q", audit, max_bytes=10)
    assert result.status == "rejected" and result.held_path is None
    assert not (tmp_path / "q").exists()


def test_rejecting_a_file_withdraws_its_older_release(tmp_path, audit):
    src = tmp_path / "scan.json"
    src.write_bytes((SCANS / "sample_scan_01.json").read_bytes())
    first = quarantine_input(src, tmp_path / "q", audit)
    assert first.released_path.exists()
    src.write_text("{ not json")
    quarantine_input(src, tmp_path / "q", audit)
    assert not first.released_path.exists()
    assert "released_copy_withdrawn" in _types(audit)


def test_cli_releases_then_summarizes_from_the_released_copy(tmp_path, monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "none")
    monkeypatch.setenv("AUDIT_LOG_PATH", str(tmp_path / "recon_audit.jsonl"))
    args = ["--input", str(SCANS / "sample_scan_01.json"), "--quarantine-dir", str(tmp_path / "q")]
    args += ["--audit", str(tmp_path / "audit.jsonl"), "--output-dir", str(tmp_path / "out")]
    assert main(args) == EXIT_RELEASED
    summary = json.loads((tmp_path / "out" / "sample_scan_01.summary.json").read_text())
    expected = json.loads((ROOT / "schemas/examples/sample_scan_01.summary.json").read_text())
    assert summary["hosts"] == expected["hosts"]
    events = AuditTrail(tmp_path / "audit.jsonl").events()
    released = Path(events[-1]["data"]["from_released_copy"])
    assert released.parts[-2:] == ("released", "sample_scan_01.json")


def test_cli_exit_codes(tmp_path, monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "none")
    base = ["--quarantine-dir", str(tmp_path / "q"), "--audit", str(tmp_path / "a.jsonl")]
    assert main(["--input", str(FIXTURES / "xxe.xml"), *base]) == EXIT_REJECTED
    assert main(["--input", str(SCANS / "sample_scan_02.json"), "--strict", *base]) == EXIT_HELD
