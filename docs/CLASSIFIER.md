# Classification agent (Assignment 4, Group 2)

Code: `src/pentest_pipeline/classifier.py`, `src/pentest_pipeline/cvss.py`. Tests: `tests/test_classifier.py`.

```
recon summary -> CLASSIFICATION -> verification -> GATE 1 (human) -> prioritization
```

Turns a recon summary into findings in the `findings.py` schema, all `pending`, ready for gate 1.

## Run it

```bash
python -m recon_agent                                    # output/sample_scan_01.summary.json
python -m pentest_pipeline.classifier                    # output/sample_scan_01.findings.json
python -m pentest_pipeline.gate1 --findings output/sample_scan_01.findings.json --reviewer NAME
```

Exit codes: `0` done, `2` the recon summary is missing or does not match the schema (nothing written).
Each run appends a `classification_run` event to `output/pipeline_audit.jsonl`.

## How it classifies

Deterministic rules. No model and no network calls, so planted text cannot change a result.

| Rule | Matches | Category | CVSS |
|---|---|---|---|
| Certificate | "certificate expired", a "not valid after" date before the summary date, or "self-signed" | `weak_crypto` | assessed (4.2) when the TLS port is known |
| SMB signing | "SMB signing not required", "message_signing: disabled" | `misconfiguration` | assessed (6.8) |
| Anonymous FTP | "Anonymous FTP login allowed" | `misconfiguration` | assessed (5.3) |
| Directory listing | "Directory listing enabled" | `info_disclosure` | assessed (5.3) |
| DNS recursion | "answers recursive queries" | `misconfiguration` | insufficient information |
| SQL error | database error text in a response | `sqli` | insufficient information |
| Reflected script | `<script>` in a response | `xss` | insufficient information |
| Exposed service | open database, RDP/VNC, Telnet or JetDirect port | `exposed_service` | insufficient information |

Every finding:

- cites the summary paths it used (`hosts[0].observations[1]`), so `gate1 --trace` follows it back to the scan entry;
- has a CVSS 3.1 value and reason for each of the 8 base metrics, or `insufficient_information` with what is missing. Vector and score are computed from the metrics, never typed in;
- lists only CVE ids that appear in the text it cites. None are looked up or added;
- is `pending`. Only gate 1 can approve it.

Impact values (C, I, A) that a scan cannot prove are written as "Assumption: ..." in the rationale, so the reviewer can see which parts are inferred.

Observations that are not classified are listed in `unclassified_observations` with a reason:
instruction-like text (withheld, never classified), normal behaviour, or no rule matched.

## Tests

- CVSS scores checked against known vectors from the specification.
- On every example summary: output passes `verification.py` with no hallucination flags (no invented CVEs, no unresolvable evidence, no unknown hosts or ports, no intrusive claims, no missing CVSS reasons).
- Weak evidence (an SQL error message alone) stays `insufficient_information` and is flagged for human review.
- Instruction-like text is never cited, even if the recon agent missed it.
- End to end: classifier output goes through gate 1, which pauses with no decisions and passes only approved findings.

## Limitations

- Rules only recognise the wording they were written for. Anything else is listed for the reviewer, not classified.
- Impact metrics are assumptions from the issue type, not from testing. A person must check them at gate 1.
- Exposed-service findings cannot be scored from a port scan alone, so they reach prioritization as Needs more info.
