# security-findings-report: iteration 1

| Eval | With skill |
|---|---|
| full-open-findings-report | 7/7 |
| critical-high-for-instructor | 7/7 |
| single-ip-report | 7/7 |
| **Total** | **21/21 (100%)** |

- Runs were executed in the development session by following SKILL.md step by step over the real stdio MCP server, because the session that created .mcp.json cannot load it. They were not independent subagent runs.
- No without-skill baseline was run: an unconstrained run would have update_finding_status available and could modify the developer's database. Baseline comparison is deferred to Option A in a fresh session.
- Every assertion here is checked programmatically from saved evidence (tool-call logs, DB snapshots, checker output, stored Markdown, rendered pages), not by eyeballing.
