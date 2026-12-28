---
title: "Microsoft Defender XDR Automation Rule Changes"

description: |
  Audits changes to Microsoft Defender XDR automation rules, including creation,
  editing, enabling, disabling, and removal.

status: "Stable"

queryType: "Audit"

risk: |
  Unauthorized or inappropriate automation rule changes could alter incident
  response behavior. A matching operation is not, by itself, evidence of malicious activity.

author:
  name: "Alex Verboon"
  link: "https://github.com/alexverboon"

references:
  - "https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-cloudappevents-table"

mitre: []

dataSources:
  - table: "CloudAppEvents"
    solution: "Microsoft Defender XDR / Microsoft Defender for Cloud Apps"

version: "2.0"
created: "2026-12-28"
lastModified: "2026-12-28"
---

![Status: Stable](https://img.shields.io/badge/status-stable-22c55e.svg)
![Type: Audit](https://img.shields.io/badge/type-audit-3b82f6.svg)
![Language: KQL](https://img.shields.io/badge/language-KQL-blue.svg)

---

# Microsoft Defender XDR Automation Rule Changes

## Query Information

### Description

Audits changes to Microsoft Defender XDR automation rules, including creation,
editing, enabling, disabling, and removal.

### Risk

Unauthorized or inappropriate automation rule changes could alter incident
response behavior. A matching operation is not, by itself, evidence of malicious activity.

### Author

- **Name:** Alex Verboon
- **Link:** https://github.com/alexverboon

### References

- [CloudAppEvents advanced hunting schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-cloudappevents-table)

### MITRE ATT&CK Technique(s)

None: no existing or defensible ATT&CK mapping was established for these configuration-audit operations.

### Data Sources

| Table | Solution |
| --- | --- |
| `CloudAppEvents` | Microsoft Defender XDR / Microsoft Defender for Cloud Apps |

### False Positives and Tuning

Approved automation rule changes performed by administrators or automation may
match this query. Review the change context and correlate results with change
tickets, authorized maintenance, and related administrative activity.

### Investigation Guidance

Review the actor, automation rule name, operation, audit record identifiers,
organization context, IP address, and timing. Verify whether the change was
authorized and assess whether it affected incident response behavior.

---

## KQL Query

```kql
CloudAppEvents
| where ActionType startswith "AutomationRule"
| extend AuditData = parse_json(RawEventData)
| where tostring(AuditData.Workload) == "MicrosoftDefender"
| extend
    AutomationRuleName = tostring(AuditData.ObjectName),
    UserPrincipalName = tostring(AuditData.UserId),
    OrganizationId = tostring(AuditData.OrganizationId),
    AuditRecordId = tostring(AuditData.Id)
| extend RuleAction = case(
    ActionType == "AutomationRuleCreated", "Created",
    ActionType == "AutomationRuleEdited", "Edited",
    ActionType == "AutomationRuleEnabled", "Enabled",
    ActionType == "AutomationRuleDisabled", "Disabled",
    ActionType == "AutomationRuleRemoved", "Removed",
    ActionType
    )
| project
    Timestamp,
    AutomationRuleName,
    RuleAction,
    ActionType,
    UserPrincipalName,
    AccountDisplayName,
    AccountObjectId,
    AccountType,
    IPAddress,
    OrganizationId,
    AuditRecordId,
    ReportId,
    RawEventData
| order by Timestamp desc
```