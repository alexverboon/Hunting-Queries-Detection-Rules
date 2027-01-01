---
title: "Copilot - Agent Approval"

description: |
  Companies can use Copilot Studio to create more advanced agents. These agents can be published to different channels within your organization, such as Microsoft 365 Copilot and Microsoft Teams. When an agent is published from Copilot Studio, the agent will be displayed in the Requests tab in the All agents list in the Microsoft 365 admin center.

  The below query shows the events when an admin approves such a request.

status: "Stable"

queryType: "Audit"

risk: |
  Approval changes can allow a Copilot Studio agent to become available to users. A matching event does not by itself indicate unauthorized activity.

author:
  name: "Alex Verboon"
  link: "https://github.com/alexverboon"

references:
  - "https://learn.microsoft.com/en-us/microsoft-365/copilot/agent-essentials/agent-lifecycle/agent-copilot-studio-requested"

mitre: []

dataSources:
  - table: "OfficeActivity"
    solution: "Microsoft Sentinel"
  - table: "CloudAppEvents"
    solution: "Microsoft Defender for Cloud Apps"

version: "2.0"
created: "2027-01-01"
lastModified: "2027-01-01"
---

![Status: Stable](https://img.shields.io/badge/status-stable-22c55e.svg)
![Type: Audit](https://img.shields.io/badge/type-audit-3b82f6.svg)
![Language: KQL](https://img.shields.io/badge/language-KQL-blue.svg)

---

# Copilot - Agent Approval

## Query Information

### Description

Companies can use Copilot Studio to create more advanced agents. These agents can be published to different channels within your organization, such as Microsoft 365 Copilot and Microsoft Teams. When an agent is published from Copilot Studio, the agent will be displayed in the Requests tab in the All agents list in the Microsoft 365 admin center.

The below query shows the events when an admin approves such a request.

### Risk

Approval changes can allow a Copilot Studio agent to become available to users. A matching event does not by itself indicate unauthorized activity.

### Author

- **Name:** Alex Verboon
- **Link:** https://github.com/alexverboon

### References

- [Manage requested Copilot Studio agents](https://learn.microsoft.com/en-us/microsoft-365/copilot/agent-essentials/agent-lifecycle/agent-copilot-studio-requested)

### MITRE ATT&CK Technique(s)

No MITRE ATT&CK technique is mapped. This query audits an administrative approval.

### Data Sources

| Table | Solution |
| --- | --- |
| `OfficeActivity` | Microsoft Sentinel |
| `CloudAppEvents` | Microsoft Defender for Cloud Apps |

---

## KQL Query

### Microsoft Sentinel

#### Office activity approval events

```kql
OfficeActivity
| where OfficeWorkload == "MicrosoftTeams"
| where Operation == "TeamsAdminAction"
| extend ApprovedAppID = tostring(ExtraProperties[0].Value)
| where NewValue == @"Approved"
| project TimeGenerated, ApprovedAppID,UserId
```

#### Defender for Cloud Apps approval events

```kql
CloudAppEvents
| where ActionType == @"TeamsAdminAction"
| extend Info = parse_json(RawEventData)
| where parse_json(Info)["NewValue"] == 'Approved'
| extend ApprovedAppID = tostring(parse_json(Info.ExtraProperties[0].Value))
| project TimeGenerated, ApprovedAppID, AccountDisplayName
```