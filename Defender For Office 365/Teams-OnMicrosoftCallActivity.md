---
title: "Teams call activity for onmicrosoft.com originators"

description: |
  Summarizes join and leave activities for Teams calls whose originator UPN ends in onmicrosoft.com, grouped by call and activity initiator.
status: "Draft"
queryType: "Audit"

risk: |
  Call activity may provide context for an investigation, but an onmicrosoft.com UPN or a matching call is not itself evidence of malicious activity or an external tenant.

author:
  name: "Alex Verboon"
  link: "https://github.com/alexverboon"

references:
  - "https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-callactivityevents-table"

mitre: []

dataSources:
  - table: "CallActivityEvents"
    solution: "Microsoft Defender for Office 365"

version: "1.0"
created: "2026-11-20"
lastModified: "2026-11-20"
---

![Status: Draft](https://img.shields.io/badge/status-draft-9ca3af.svg)
![Type: Audit](https://img.shields.io/badge/type-audit-3b82f6.svg)
![Language: KQL](https://img.shields.io/badge/language-KQL-blue.svg)

---

# Teams call activity for onmicrosoft.com originators

## Query Information

### Description

This Microsoft Defender XDR advanced hunting query filters calls by the originator UPN suffix and summarizes `JoinCall` and `LeaveCall` activities by call, originator, and activity initiator. It reports the earliest join and latest leave timestamps, their difference in minutes, and the set of observed activity types. There is no explicit time filter.

The calculated duration is the span between the earliest join and latest leave in each group, not necessarily continuous attendance. Missing join or leave events can result in null timestamps and duration. The suffix alone does not establish whether an originator is external.

### Risk

Call activity can provide context for an investigation, but a matching UPN or call does not establish malicious behavior. Review the identities and surrounding activity before drawing conclusions.

### Author

- **Name:** Alex Verboon
- **Link:** https://github.com/alexverboon

### References

- [CallActivityEvents table in the advanced hunting schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-callactivityevents-table)
- [Help on the line: How a Microsoft Teams support call led to compromise](https://www.microsoft.com/en-us/security/blog/2026/03/16/help-on-the-line-how-a-microsoft-teams-support-call-led-to-compromise/?utm_source=chatgpt.com)
- [Impersonating IT support: how threat actors turn a remote session into enterprise-wide access](https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/?utm_source=chatgpt.com)

### Data Sources

| Table | Solution |
| --- | --- |
| `CallActivityEvents` | Microsoft Defender for Office 365 |

---

## KQL Query

```kql
CallActivityEvents
| where OriginatorUpn endswith "onmicrosoft.com"
| where ActivityType in ("JoinCall", "LeaveCall")
| summarize
    JoinTime = minif(ActivityTimestamp, ActivityType == "JoinCall"),
    LeaveTime = maxif(ActivityTimestamp, ActivityType == "LeaveCall"),
    Activities = make_set(ActivityType)
    by CallId, OriginatorUpn, ActivityInitiatorUpn
| extend CallDuration = LeaveTime - JoinTime
| extend CallDurationMinutes = round(CallDuration / 1m, 2)
| project
    CallId,
    OriginatorUpn,
    ActivityInitiatorUpn,
    JoinTime,
    LeaveTime,
    CallDuration,
    CallDurationMinutes,
    Activities
| order by JoinTime desc


```
CloudAppEvents
| where Timestamp > ago(7d)
| where Application == "Microsoft Teams"
| where
    (ActionType == "ChatCreated" and IsExternalUser == true)
    or ActionType in~ (
        "TeamsImpersonationDetected",
        "SecurityRiskInCallDetected")
| order by Timestamp desc
```