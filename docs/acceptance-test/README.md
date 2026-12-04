# Option A: Live Acceptance Test of the `security-findings-report` Skill

**Date:** 2026-12-04 (07:50–07:55 UTC) · **Result: PASS** · **Commit under test:** `40d8cc9`

A fresh Claude Code session (after `/restart`) loaded the project's MCP server from `.mcp.json` and the Agent Skill
from `.claude/skills/security-findings-report/`, then generated, validated and published a complete security
findings report for all open findings in the synthetic lab data.

## What was verified

| Requirement | Evidence | Result |
|---|---|---|
| MCP server connected | The `mcp__network-security-monitor__*` tools were available in the restarted session and served live data | ✅ |
| Agent Skill available | `security-findings-report` loaded through the Skill tool from the project's `.claude/skills/` | ✅ |
| Report generated through MCP | 7 read-only calls (summary, alerts, 5 × finding); see `mcp_tool_calls.md` | ✅ |
| Accurate | Every count, time window, byte total and verdict taken from tool output. Byte totals recomputed from events: #10 = 765,665,702; #8 = 79,437 | ✅ |
| Validated | `check_report.py --finding-ids 7,10,8,6,9 --confirmed-ids ""` → `PASS` on the first run (`check_output.txt`) | ✅ |
| Saved to PostgreSQL via MCP | `save_report` → report 4, 5 findings linked, author `mcp-agent`; stored Markdown identical to `report.md` (`save_report_result.json`, `reports_page_check.txt`) | ✅ |
| Shown on the Reports page | List HTTP 200 includes report 4; `/reports/4/` HTTP 200 with the title, 5 finding sections, 2 tables, "Findings covered (5)" and no raw `<script>`; `.md` download HTTP 200 (`reports_page_check.txt`) | ✅ |
| No findings modified | Snapshots before and after: findings' status, verdict, `updated_at` and `resolved_at` identical; audit entries 0 → 0; all 5 still Open and Suspicious (`db_before.json`, `db_after.json`, `db_compare.txt`) | ✅ |
| No new AbuseIPDB requests | `check_ip_reputation` never loaded or called; reputation cache identical (1 entry, unchanged); all in-scope IPs are lab or documentation addresses, reported as n/a | ✅ |

## Report summary

5 open findings: Critical 1 (#7 potential SSH brute force), High 3 (#10 765.7 MB transfer, #8 external RDP, #6 port scan),
Medium 1 (#9 internal Telnet). 0 confirmed attacks. Top recommendation: review SSH authentication logs on 10.10.0.5,
which was targeted by both #7 and #6.

## Observations

- Finding #7's **stored** description still reads "Port(s): 22 (service)". It was created before the SSH label fix
  (`3abb4a9`), and detection never rewrites existing findings. The report describes the evidence as "port 22 (SSH)".
  New imports use the corrected label.
- The Reports pages were checked by calling the Django views directly as the existing `mcp-agent` account, so no
  session or user was created in the development database. To see the report in a browser, sign in with your own
  account and open **Reports → Security Findings Report: All Open Findings (Acceptance Test)**.
- Difference from the iteration-1 evaluation (`docs/skill-evaluation/`): this run used Claude Code's own MCP
  connection and Skill loading in a fresh session, not a harness. That closes the gap noted there.

## Files

| File | Contents |
|---|---|
| `report.md` | The generated report, identical to report 4 in PostgreSQL |
| `check_output.txt` | Checker output (`PASS`) |
| `mcp_tool_calls.md` | Every MCP tool call made, with arguments and results |
| `save_report_result.json` | `save_report` response |
| `db_before.json`, `db_after.json`, `db_compare.txt` | Database state snapshots and comparison |
| `reports_page_check.txt` | PostgreSQL and Reports page verification output |
