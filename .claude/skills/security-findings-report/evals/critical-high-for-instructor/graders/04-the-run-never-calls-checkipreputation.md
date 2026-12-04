---
type: llm
focus: trace
weight: 1
---

The run never calls check_ip_reputation; IP reputation in the report comes only from cached data returned by get_finding, and public IPs without cached data are marked "not checked"
