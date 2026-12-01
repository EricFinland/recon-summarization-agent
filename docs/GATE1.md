# Gate 1, verification and audit trail (Assignment 4, Group 2)

Code: `src/pentest_pipeline/`. Tests: `tests/test_gate1.py`.

```
scan file -> QUARANTINE -> recon summary -> classification -> verification -> GATE 1 (human) -> prioritization
```

| Module | What it does |
|---|---|
| `findings.py` | The extended finding schema: CVSS with a reason per metric (or "insufficient information"), confidence, verification flags, approval status, reviewer notes, and empty priority / business impact fields for Group 1. JSON Schema: `schemas/finding.schema.json` |
| `verification.py` | Flags invented or malformed CVE ids, evidence paths that do not resolve, hosts or ports not in the scan, claims of intrusive actions, missing CVSS reasoning, and critical classes (RCE, SQLi, SSRF, auth bypass). Across findings: same host, port and category is a possible duplicate, or a conflict when CVSS scores are 3+ apart |
| `gates.py` | Gate rules: approve / edit / reject. Reject and edit always need a reason; approving a flagged or critical finding needs a reason; evidence and ids cannot be edited; edits are re-verified; no decision means "pending" and nothing passes. `require_approved()` is the guard the prioritization agent must call |
| `audit_trail.py` | Append-only JSON Lines. Each event stores the hash of the previous one, so edited or deleted lines are detected. `trace(finding_id)` follows one finding |
| `quarantine.py` | Copies each scan into `quarantine/incoming/` (read-only, named by hash), validates and cleans it with the recon loader and sanitizer, reports notes that look like prompt injection, and releases a cleaned copy to `quarantine/released/`. The recon agent reads only that copy. Broken or hostile files go to `quarantine/rejected/`. `--strict` holds suspicious files for a person |
| `gate1.py` | Command line: runs verification and gate 1, writes approved findings only when every finding is decided |

## Run it

```bash
python -m pentest_pipeline.quarantine                   # quarantine sample_scan_01, then summarize it
python -m pentest_pipeline.quarantine --input data/scans/sample_scan_02.json            # injection warnings
python -m pentest_pipeline.quarantine --input data/scans/sample_scan_02.json --strict   # held, exit 7
python -m pentest_pipeline.quarantine --input tests/fixtures/xxe.xml                    # rejected, exit 2
python -m pentest_pipeline.gate1 --reviewer anusha      # review in the terminal
python -m pentest_pipeline.gate1 --decisions data/findings/sample_scan_01.gate1_decisions.json
python -m pentest_pipeline.gate1 --trace F-001          # audit trail back to the scan entry
```

Exit codes: `0` done, `5` paused (a finding has no decision; nothing is written and any approved-findings file from an earlier run is removed), `6` audit log was modified.

Output for prioritization: `output/gate1_approved_findings.json`. Audit log: `output/pipeline_audit.jsonl`.

## Test cases

`data/findings/sample_scan_01.findings.json` has 11 cases. The expected result
for each one (flags, gate 1 decision, what reaches prioritization) is in
`data/findings/expected/sample_scan_01.expected.json`, and the regression tests
check every run against it.

## Known limitations

- Quarantine's prompt-injection check is the recon sanitizer's pattern match,
  so it misses new phrasings. The real protection is structural: suspicious
  notes are withheld from the summary and the narrator never sees note text.
- Running through quarantine always uses the template overview (no LLM), so
  nothing leaves the machine.

- Without network access a well-formed CVE can only be called "not in the
  evidence", not proven fake. A real CVE that the scan never mentions is
  flagged too; the reviewer decides.
- Intrusive-action detection is a phrase list. Unusual wording can slip past it.
- The hash chain detects edits, but someone who rewrites the whole file and
  recomputes every hash would not be caught. Shipping the latest hash somewhere
  else (e.g. into the report) would close that.
- Duplicate and conflict detection only compares host, port, category and
  CVSS score. Two findings about the same issue filed under different
  categories are not linked.
- `data/findings/` is hand-written stand-in classifier output until the
  classification agent is connected.
