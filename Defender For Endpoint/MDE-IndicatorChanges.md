---
title: "Defender for Endpoint Indicator Changes"

description: |
  Audits matching indicator add, update, remove, and delete events in
  CloudAppEvents, including the actor and indicator details when available.

status: "Draft"
queryType: "Audit"

risk: |
  Unauthorized or inappropriate indicator changes could affect blocking or
  alerting. A matching operation alone does not establish malicious activity.

author:
  name: "Alex Verboon"
  link: "https://github.com/alexverboon"

references:
  - "https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-cloudappevents-table"
  - "https://learn.microsoft.com/en-us/defender-endpoint/indicator-manage"

mitre: []

dataSources:
  - table: "CloudAppEvents"
    solution: "Microsoft Defender for Cloud Apps / Microsoft Defender XDR"

version: "1.0"
created: "2026-12-14"
lastModified: "2026-12-14"
---

![Status: Draft](https://img.shields.io/badge/status-draft-9ca3af.svg)
![Type: Audit](https://img.shields.io/badge/type-audit-3b82f6.svg)
![Language: KQL](https://img.shields.io/badge/language-KQL-blue.svg)

---

# Defender for Endpoint Indicator Changes

## Query Information

### Description

Audits events whose action type matches `AddIndicator`, `UpdateIndicator`,
`RemoveIndicator`, or `DeleteIndicator`, ignoring case. It extracts the actor
and indicator properties from raw event data and orders results newest first.
The query does not restrict the workload or specify a time filter.

### Risk

Unauthorized or inappropriate indicator changes could affect blocking or
alerting. A matching operation alone does not establish malicious activity.

### Author

- **Name:** Alex Verboon
- **Link:** https://github.com/alexverboon

### References

- [CloudAppEvents advanced hunting schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-cloudappevents-table)
- [Manage indicators in Microsoft Defender for Endpoint](https://learn.microsoft.com/en-us/defender-endpoint/indicator-manage)

### MITRE ATT&CK Technique(s)

None: indicator changes alone do not establish adversary behavior.

### Data Sources

| Table | Solution |
| --- | --- |
| `CloudAppEvents` | Microsoft Defender for Cloud Apps / Microsoft Defender XDR |

---

## KQL Query

```kql
CloudAppEvents
| where ActionType in~ ("AddIndicator", "UpdateIndicator", "RemoveIndicator", "DeleteIndicator")
| extend Raw = parse_json(RawEventData)
| extend
    Workload = tostring(Raw.Workload),
    CreatedBySource = tostring(Raw.CreatedBySource),
    Actor = tostring(Raw.UserId),
    IndicatorId = tostring(Raw.IndicatorId),
    IndicatorType = tostring(Raw.IndicatorType),
    IndicatorValue = tostring(Raw.IndicatorValue),
    IndicatorAction = tostring(Raw.IndicatorAction),
    IndicatorTitle = tostring(Raw.IndicatorTitle),
    IndicatorDescription = tostring(Raw.IndicatorDescription),
    AlertSeverity = tostring(Raw.IndicatorAlertSeverity),
    GenerateAlerts = tobool(Raw.IndicatorGenerateAlerts),
    BypassDuration = toint(Raw.IndicatorBypassDuration),
    DeviceGroups = tostring(Raw.IndicatorDeviceGroups),
    NotificationUrl = tostring(Raw.IndicatorNotificationUrl)
| project
    Timestamp,
    ActionType,
    Workload,
    CreatedBySource,
    Actor,
    IndicatorId,
    IndicatorType,
    IndicatorValue,
    IndicatorAction,
    IndicatorTitle,
    IndicatorDescription,
    AlertSeverity,
    GenerateAlerts,
    BypassDuration,
    DeviceGroups,
    NotificationUrl,
    ReportId
| order by Timestamp desc
```
