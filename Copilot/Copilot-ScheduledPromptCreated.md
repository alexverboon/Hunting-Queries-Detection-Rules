---
title: "Microsoft 365 - Copilot"

description: |
  ScheduledPromptCreated events. Lists CloudAppEvents records with the ScheduledPromptCreated action type and returns the scenario type, prompt text, and trigger mode from the raw event data.

status: "InProgress"

queryType: "Audit"

risk: |
  Scheduled prompts can run Copilot tasks repeatedly, and their text might contain sensitive information or instructions that warrant review. A matching event does not by itself indicate malicious activity.

author:
  name: "Alex Verboon"
  link: "https://github.com/alexverboon"

references:
  - "https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-cloudappevents-table"

mitre: []

dataSources:
  - table: "CloudAppEvents"
    solution: "Microsoft Defender for Cloud Apps"

version: "2.0"
created: "2027-01-01"
lastModified: "2027-01-01"
---

![Status: In Progress](https://img.shields.io/badge/status-in%20progress-eab308.svg)
![Type: Audit](https://img.shields.io/badge/type-audit-3b82f6.svg)
![Language: KQL](https://img.shields.io/badge/language-KQL-blue.svg)

---

# Microsoft 365 - Copilot

## Query Information

### Description

ScheduledPromptCreated events. Lists CloudAppEvents records with the ScheduledPromptCreated action type and returns the scenario type, prompt text, and trigger mode from the raw event data.

### Risk

Scheduled prompts can run Copilot tasks repeatedly, and their text might contain sensitive information or instructions that warrant review. A matching event does not by itself indicate malicious activity.

### Author

- **Name:** Alex Verboon
- **Link:** https://github.com/alexverboon

### References

- [CloudAppEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-cloudappevents-table)

### MITRE ATT&CK Technique(s)

No MITRE ATT&CK technique is mapped. Creating a scheduled prompt alone does not establish adversary behavior.

### Data Sources

| Table | Solution |
| --- | --- |
| `CloudAppEvents` | Microsoft Defender for Cloud Apps |

---

## KQL Query

### Defender XDR

```kql
CloudAppEvents
| where ActionType == @"ScheduledPromptCreated"
| extend PromptText = parse_json(RawEventData)["PromptText"]
| extend ScenarioType = parse_json(RawEventData)["ScenarioType"]
| extend TriggerMode = parse_json(RawEventData)["TriggerMode"]
| project ScenarioType, PromptText, TriggerMode
```
