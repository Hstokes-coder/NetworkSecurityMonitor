---
tags: [skill-creator, security-findings-report]
max_turns: 40
timeout_seconds: 900
allowed_tools: [Read, Glob, Grep, Skill, Write, Edit, Bash, mcp__network-security-monitor__get_security_summary, mcp__network-security-monitor__get_alerts, mcp__network-security-monitor__get_finding, mcp__network-security-monitor__check_ip_reputation, mcp__network-security-monitor__update_finding_status, mcp__network-security-monitor__save_report]
---

Generate a security findings report for all open findings in the network monitor and publish it so the team can read it on the Reports page.
