# Security Findings Report: Critical and High Alerts since 2026-12-01

**Generated:** 2026-12-04 06:26 UTC · **Source:** Network Security Monitor (MCP) · **Prepared by:** Claude via the security-findings-report skill

> Findings are automated detections of **suspicious activity** unless their verdict is **Confirmed attack**.
> IP reputation scores are community reports from AbuseIPDB: context, not proof.

## Executive Summary

Four Critical or High findings were active on 2026-12-01: 1 Critical and 3 High. None has been confirmed as an attack; all four are suspicious activity pending review. The most serious is a potential SSH brute-force attempt on 10.10.0.5 (#7), which was also the target of a possible port scan (#6). The others are about 765.7 MB sent from 10.10.0.15 to one external address (#10) and allowed RDP access to 10.10.0.12 from outside the internal networks (#8). The priority is to check 10.10.0.5's SSH logs and verify the large transfer.

## Scope and Data Sources

- **Findings included:** status Open or Investigating; minimum risk High (Critical and High); active on or after 2026-12-01 (UTC)
- **Activity window:** 2026-12-01 10:15:03 UTC to 2026-12-01 15:12:00 UTC
- **Data:** 386 network events from 2 log uploads; last upload 2026-12-04 04:37:02 UTC
- **Coverage:** 4 findings in scope; all 4 detailed below. One open Medium finding is outside this report's scope.

## Risk Overview

| Risk | Findings | Confirmed attacks | Suspicious (unconfirmed) |
|---|---|---|---|
| Critical | 1 | 0 | 1 |
| High | 3 | 0 | 3 |
| Medium | n/a (out of scope) | n/a | n/a |
| Low | n/a (out of scope) | n/a | n/a |

| ID | Risk | Finding | Status | Verdict |
|---|---|---|---|---|
| #7 | Critical | Potential brute-force attempt from 203.0.113.45 | Open | Suspicious activity |
| #10 | High | Unusually large data transfer from 10.10.0.15 | Open | Suspicious activity |
| #8 | High | Allowed access to sensitive service from external host 192.0.2.77 | Open | Suspicious activity |
| #6 | High | Possible port scan from 198.51.100.66 | Open | Suspicious activity |

## Findings

### Finding #7: Potential brute-force attempt from 203.0.113.45

- **Risk:** Critical · **Status:** Open · **Rule:** Repeated Denied Connections
- **Verdict:** Suspicious activity (unconfirmed)
- **Source:** `203.0.113.45` · **Destination:** `10.10.0.5`
- **Active:** 2026-12-01 12:00:12 UTC to 2026-12-01 12:08:28 UTC (35 events)
- **IP reputation:** n/a (private or lab address)

**Evidence.** 35 denied TCP attempts to port 22 (SSH) in about eight minutes, against a threshold of 20 in 10 minutes. The firewall blocked them; the log cannot show whether any credentials were tried or whether any attempt succeeded.

**Audit history.** No changes yet.

**Recommended next steps.**
1. Review SSH authentication logs on 10.10.0.5.
2. Enforce key-only or MFA authentication and consider automatic blocking.

### Finding #10: Unusually large data transfer from 10.10.0.15

- **Risk:** High · **Status:** Open · **Rule:** Large Data Transfer
- **Verdict:** Suspicious activity (unconfirmed)
- **Source:** `10.10.0.15` · **Destination:** `203.0.113.200`
- **Active:** 2026-12-01 15:00:00 UTC to 2026-12-01 15:12:00 UTC (5 events)
- **IP reputation:** n/a (private or lab address)

**Evidence.** 765,665,702 bytes (about 765.7 MB) over 5 allowed connections in 12 minutes, against a threshold of 500 MB in 60 minutes. Consistent with exfiltration, but also with backups or updates.

**Audit history.** No changes yet.

**Recommended next steps.**
1. Confirm with the host owner whether the transfer was expected.
2. Check what data 10.10.0.15 holds and whether 203.0.113.200 is an approved destination.

### Finding #8: Allowed access to sensitive service from external host 192.0.2.77

- **Risk:** High · **Status:** Open · **Rule:** Sensitive Port Access
- **Verdict:** Suspicious activity (unconfirmed)
- **Source:** `192.0.2.77` · **Destination:** `10.10.0.12`
- **Active:** 2026-12-01 13:30:00 UTC to 2026-12-01 13:44:00 UTC (3 events)
- **IP reputation:** n/a (private or lab address)

**Evidence.** 3 allowed connections to RDP (port 3389) from a source outside the internal lab networks.

**Audit history.** No changes yet.

**Recommended next steps.**
1. Confirm that 192.0.2.77 is authorized.
2. Restrict RDP to admin networks or a VPN.

### Finding #6: Possible port scan from 198.51.100.66

- **Risk:** High · **Status:** Open · **Rule:** Port Scan
- **Verdict:** Suspicious activity (unconfirmed)
- **Source:** `198.51.100.66` · **Destination:** `10.10.0.5`
- **Active:** 2026-12-01 10:15:03 UTC to 2026-12-01 10:16:43 UTC (40 events)
- **IP reputation:** n/a (private or lab address)

**Evidence.** 40 distinct ports probed in under two minutes, all denied or dropped. The pattern is consistent with reconnaissance.

**Audit history.** No changes yet.

**Recommended next steps.**
1. Confirm whether this was an authorized vulnerability scan.
2. Review the services exposed on 10.10.0.5.

## Recommendations

1. **Review 10.10.0.5:** it is targeted by #7 and #6. Check its SSH logs and hardening first.
2. **Verify the large transfer:** confirm whether the transfer from 10.10.0.15 (#10) was authorized.
3. **Restrict RDP exposure:** limit access to 10.10.0.12 (#8).
4. **Manual IP reputation checks:** none needed. All addresses are private or documentation (lab) addresses.

## Methodology and Limitations

- Findings come from rule-based detection over uploaded firewall logs, using fixed thresholds; detection runs per upload.
- Firewall logs show connections, not authentication outcomes, so brute-force findings are *potential*.
- Automated findings stay "Suspicious activity" until a Lead Analyst confirms them.
- IP reputation is shown only where already cached; no new lookups were made for this report.
- All times are UTC.
