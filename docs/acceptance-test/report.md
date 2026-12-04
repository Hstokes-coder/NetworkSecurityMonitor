# Security Findings Report: All Open Findings (Acceptance Test)

**Generated:** 2026-12-04 07:55 UTC · **Source:** Network Security Monitor (MCP) · **Prepared by:** Claude via the security-findings-report skill

> Findings are automated detections of **suspicious activity** unless their verdict is **Confirmed attack**.
> IP reputation scores are community reports from AbuseIPDB: context, not proof.

## Executive Summary

Five findings are open: 1 Critical, 3 High and 1 Medium. None has been confirmed as an attack; all five are suspicious activity awaiting analyst review. The most serious is a potential SSH brute-force attempt (#7): 35 connection attempts from 203.0.113.45 to port 22 on 10.10.0.5 were blocked within about eight minutes. The same server was probed by a possible port scan earlier that day (#6). Separately, internal host 10.10.0.15 sent about 765.7 MB to a single external address in twelve minutes (#10). The most important next step is to review authentication logs on 10.10.0.5 and confirm whether the large transfer from 10.10.0.15 was authorized.

## Scope and Data Sources

- **Findings included:** status Open or Investigating; all risk levels; no rule or IP filter
- **Activity window:** 2026-12-01 10:15:03 UTC to 2026-12-01 15:12:00 UTC
- **Data:** 386 network events from 2 log uploads; last upload 2026-12-04 04:37:02 UTC; all findings come from `lab_network_logs.csv` (synthetic lab data)
- **Coverage:** 5 findings in scope; all 5 detailed below (none truncated)

## Risk Overview

| Risk | Findings | Confirmed attacks | Suspicious (unconfirmed) |
|---|---|---|---|
| Critical | 1 | 0 | 1 |
| High | 3 | 0 | 3 |
| Medium | 1 | 0 | 1 |
| Low | 0 | 0 | 0 |

| ID | Risk | Finding | Status | Verdict |
|---|---|---|---|---|
| #7 | Critical | Potential brute-force attempt from 203.0.113.45 | Open | Suspicious activity |
| #10 | High | Unusually large data transfer from 10.10.0.15 | Open | Suspicious activity |
| #8 | High | Allowed access to sensitive service from external host 192.0.2.77 | Open | Suspicious activity |
| #6 | High | Possible port scan from 198.51.100.66 | Open | Suspicious activity |
| #9 | Medium | Allowed access to sensitive service from internal host 10.10.0.20 | Open | Suspicious activity |

## Findings

### Finding #7: Potential brute-force attempt from 203.0.113.45

- **Risk:** Critical · **Status:** Open · **Rule:** Repeated Denied Connections
- **Verdict:** Suspicious activity (unconfirmed)
- **Source:** `203.0.113.45` · **Destination:** `10.10.0.5`
- **Active:** 2026-12-01 12:00:12 UTC to 2026-12-01 12:08:28 UTC (35 events)
- **IP reputation:** n/a (private or lab address)

**Evidence.** 35 TCP connection attempts to port 22 (SSH) on 10.10.0.5 were denied by the firewall within about eight minutes, against a detection threshold of 20 in 10 minutes. The 25 events reviewed are all denials from varying source ports with 0 bytes transferred, spaced roughly 8 to 25 seconds apart. The firewall log does not show whether credentials were attempted or whether any attempt succeeded. The risk is Critical because SSH provides remote administrative access.

**Audit history.** No changes yet.

**Recommended next steps.**
1. Review SSH authentication logs on 10.10.0.5 for 12:00–12:09 UTC on 2026-12-01 to check whether any login from 203.0.113.45 succeeded.
2. Confirm SSH on 10.10.0.5 accepts only key-based or MFA authentication, and consider fail2ban-style automatic blocking.
3. If the authentication logs show malicious intent, a Lead Analyst should decide whether to confirm this finding.

### Finding #10: Unusually large data transfer from 10.10.0.15

- **Risk:** High · **Status:** Open · **Rule:** Large Data Transfer
- **Verdict:** Suspicious activity (unconfirmed)
- **Source:** `10.10.0.15` · **Destination:** `203.0.113.200`
- **Active:** 2026-12-01 15:00:00 UTC to 2026-12-01 15:12:00 UTC (5 events)
- **IP reputation:** n/a (private or lab address)

**Evidence.** 5 allowed TCP connections to port 443 on 203.0.113.200, three minutes apart, each carrying between 151.5 MB and 154.4 MB. In total that is 765,665,702 bytes (about 765.7 MB) in 12 minutes, against a threshold of 500 MB in 60 minutes. The regular interval and steady size fit a scheduled backup or sync as well as data exfiltration.

**Audit history.** No changes yet.

**Recommended next steps.**
1. Ask the owner of 10.10.0.15 whether a backup, sync or update was scheduled for 15:00 UTC on 2026-12-01.
2. Identify what data 10.10.0.15 holds and whether 203.0.113.200 is an approved destination.
3. Watch for repeat transfers at the same interval.

### Finding #8: Allowed access to sensitive service from external host 192.0.2.77

- **Risk:** High · **Status:** Open · **Rule:** Sensitive Port Access
- **Verdict:** Suspicious activity (unconfirmed)
- **Source:** `192.0.2.77` · **Destination:** `10.10.0.12`
- **Active:** 2026-12-01 13:30:00 UTC to 2026-12-01 13:44:00 UTC (3 events)
- **IP reputation:** n/a (private or lab address)

**Evidence.** 3 allowed TCP connections from 192.0.2.77, which is outside the internal lab networks, to RDP (port 3389) on 10.10.0.12. They were seven minutes apart and carried 79,437 bytes in total, which suggests real sessions rather than single probes. RDP on this host is reachable from outside the internal networks.

**Audit history.** No changes yet.

**Recommended next steps.**
1. Confirm whether 192.0.2.77 belongs to an authorized administrator or vendor.
2. Restrict RDP on 10.10.0.12 to admin networks or a VPN, and remove external exposure.

### Finding #6: Possible port scan from 198.51.100.66

- **Risk:** High · **Status:** Open · **Rule:** Port Scan
- **Verdict:** Suspicious activity (unconfirmed)
- **Source:** `198.51.100.66` · **Destination:** `10.10.0.5`
- **Active:** 2026-12-01 10:15:03 UTC to 2026-12-01 10:16:43 UTC (40 events)
- **IP reputation:** n/a (private or lab address)

**Evidence.** 198.51.100.66 contacted 40 distinct TCP ports on 10.10.0.5 in under two minutes, against a threshold of 20 ports in 5 minutes. All 40 attempts were denied or dropped. The 25 events reviewed target scattered ports below 1025, every 1–4 seconds, which is consistent with reconnaissance. The scan came about 1 hour 45 minutes before the potential brute-force activity against the same server (#7), although from a different source address.

**Audit history.** No changes yet.

**Recommended next steps.**
1. Confirm whether this was an authorized vulnerability scan.
2. Review which services 10.10.0.5 exposes, and consider rate-limiting or blocking 198.51.100.66.

### Finding #9: Allowed access to sensitive service from internal host 10.10.0.20

- **Risk:** Medium · **Status:** Open · **Rule:** Sensitive Port Access
- **Verdict:** Suspicious activity (unconfirmed)
- **Source:** `10.10.0.20` · **Destination:** `203.0.113.9`
- **Active:** 2026-12-01 14:00:00 UTC to 2026-12-01 14:00:00 UTC (1 event)
- **IP reputation:** n/a (private or lab address)

**Evidence.** 1 allowed TCP connection from internal host 10.10.0.20 to Telnet (port 23) on 203.0.113.9, sending 642 bytes. Telnet transmits credentials in clear text. The activity may be legitimate administration or lateral movement.

**Audit history.** No changes yet.

**Recommended next steps.**
1. Confirm with the owner of 10.10.0.20 whether this Telnet session was expected.
2. Replace Telnet with SSH where possible.

## Recommendations

1. **Investigate 10.10.0.5 first:** review its SSH authentication logs and hardening. It was the target of both the potential brute-force attempt (#7) and the possible port scan (#6).
2. **Verify the 765.7 MB outbound transfer:** confirm with the host owner whether the transfer from 10.10.0.15 (#10) was authorized.
3. **Close external RDP exposure:** restrict RDP on 10.10.0.12 (#8) to admin networks or a VPN.
4. **Retire Telnet:** confirm, then replace, the Telnet use from 10.10.0.20 (#9).
5. **Manual IP reputation checks:** none needed. Every address in these findings is a private or documentation (lab) address and is never sent to AbuseIPDB.

## Methodology and Limitations

- Findings come from rule-based detection (port scan, potential brute force, sensitive port access, large transfer) run over uploaded firewall logs, using fixed thresholds.
- Detection runs per upload; activity spread across separate uploads is not correlated.
- Firewall logs show connections, not authentication outcomes, so brute-force findings are *potential*.
- Automated findings stay "Suspicious activity" until a Lead Analyst confirms them.
- Evidence summaries for #7 and #6 are based on the first 25 events returned per finding, together with each finding's recorded event count and description.
- IP reputation is shown only where already cached; no new lookups were made for this report.
- All times are UTC.
