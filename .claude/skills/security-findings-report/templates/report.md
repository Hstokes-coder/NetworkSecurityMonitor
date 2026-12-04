# Security Findings Report: {{SCOPE_SHORT}}

**Generated:** {{YYYY-MM-DD HH:MM}} UTC · **Source:** Network Security Monitor (MCP) · **Prepared by:** Claude via the security-findings-report skill

> Findings are automated detections of **suspicious activity** unless their verdict is **Confirmed attack**.
> IP reputation scores are community reports from AbuseIPDB: context, not proof.

## Executive Summary

{{3–5 sentences: findings in scope by risk; the most serious activity, with finding IDs; confirmed vs. suspicious count; the single most important next step.}}

## Scope and Data Sources

- **Findings included:** {{status filter, minimum risk, rule/IP filter}}
- **Activity window:** {{earliest first_seen}} UTC to {{latest last_seen}} UTC
- **Data:** {{N}} network events from {{N}} log upload(s); last upload {{timestamp}} UTC
- **Coverage:** {{N}} findings in scope; {{N}} detailed below{{; remaining N summarized in the table at the end, if any}}

## Risk Overview

| Risk | Findings | Confirmed attacks | Suspicious (unconfirmed) |
|---|---|---|---|
| Critical | {{n}} | {{n}} | {{n}} |
| High | {{n}} | {{n}} | {{n}} |
| Medium | {{n}} | {{n}} | {{n}} |
| Low | {{n}} | {{n}} | {{n}} |

| ID | Risk | Finding | Status | Verdict |
|---|---|---|---|---|
| #{{id}} | {{risk}} | {{title}} | {{status}} | {{verdict}} |

## Findings

### Finding #{{id}}: {{title}}

- **Risk:** {{risk}} · **Status:** {{status}} · **Rule:** {{rule}}
- **Verdict:** {{Suspicious activity (unconfirmed) | Confirmed attack}}
- **Source:** `{{source_ip}}` · **Destination:** `{{destination_ip or "multiple"}}`
- **Active:** {{first_seen}} UTC to {{last_seen}} UTC ({{event_count}} events)
- **IP reputation:** {{score% (level), N reports, ISP, country, checked DATE UTC | not checked | n/a (private or lab address)}}

**Evidence.** {{Concise summary of the triggering events: counts, ports, actions, bytes, time span.}}

**Audit history.** {{Each status/verdict change: who, when (UTC), from → to, explanation. Or "No changes yet."}}

**Recommended next steps.**
1. {{Proportionate action appropriate to the rule}}
2. {{...}}

<!-- Repeat "### Finding #id" for each detailed finding, highest risk first. -->

## Recommendations

1. **{{Highest-priority action}}:** {{why, which findings (#ids)}}
2. {{...}}
3. **Manual IP reputation checks:** {{public IPs marked "not checked", if any}}

## Methodology and Limitations

- Findings come from rule-based detection (port scan, potential brute force, sensitive port access, large transfer) run over uploaded firewall logs, using fixed thresholds.
- Detection runs per upload; activity spread across separate uploads is not correlated.
- Firewall logs show connections, not authentication outcomes, so brute-force findings are *potential*.
- Automated findings stay "Suspicious activity" until a Lead Analyst confirms them.
- IP reputation is shown only where already cached; no new lookups were made for this report.
- All times are UTC.
