---
title: "Copilot - Jailbreak Detection"

description: |
  This query retrieves events about Copilot jailbreak attempts. The first query returns CopilotInteraction records where a message is flagged as a detected jailbreak. The second query returns accessed resource entries named JailBreak.

status: "InProgress"

queryType: "ThreatHunting"

risk: |
  A successful jailbreak could cause Copilot to bypass its safety controls and produce unintended output or actions. A matching event indicates a detection and does not by itself confirm that the jailbreak succeeded.

author:
  name: "Alex Verboon"
  link: "https://github.com/alexverboon"

references:
  - "https://atlas.mitre.org/techniques/AML.T0054"
  - "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/queries/copilotactivity"
  - "https://techcommunity.microsoft.com/blog/microsoftsentinelblog/the-microsoft-copilot-data-connector-for-microsoft-sentinel-is-now-in-public-pre/4491986"

mitre: []

mitreAtlas:
  - id: "AML.T0054"
    name: "LLM Jailbreak"
    url: "https://atlas.mitre.org/techniques/AML.T0054"

dataSources:
  - table: "CopilotActivity"
    solution: "Microsoft Sentinel - Microsoft Copilot data connector"

version: "2.0"
created: "2027-01-01"
lastModified: "2027-01-01"
---

![Status: In Progress](https://img.shields.io/badge/status-in%20progress-eab308.svg)
![Type: Threat Hunting](https://img.shields.io/badge/type-threat%20hunting-f97316.svg)
![Language: KQL](https://img.shields.io/badge/language-KQL-blue.svg)

---

# Copilot - Jailbreak Detection

## Query Information

### Description

This query retrieves events about Copilot jailbreak attempts. The first query returns CopilotInteraction records where a message is flagged as a detected jailbreak. The second query returns accessed resource entries named JailBreak.

### Risk

A successful jailbreak could cause Copilot to bypass its safety controls and produce unintended output or actions. A matching event indicates a detection and does not by itself confirm that the jailbreak succeeded.

### Author

- **Name:** Alex Verboon
- **Link:** https://github.com/alexverboon

### References

- [LLM Jailbreak](https://atlas.mitre.org/techniques/AML.T0054)
- [Queries for the CopilotActivity table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/queries/copilotactivity)
- [The Microsoft Copilot Data Connector for Microsoft Sentinel is Now in Public Preview](https://techcommunity.microsoft.com/blog/microsoftsentinelblog/the-microsoft-copilot-data-connector-for-microsoft-sentinel-is-now-in-public-pre/4491986)

### MITRE ATT&CK Technique(s)

No MITRE ATT&CK technique is mapped.

### MITRE ATLAS Technique(s)

| Technique ID | Title | Link |
| --- | --- | --- |
| AML.T0054 | LLM Jailbreak | https://atlas.mitre.org/techniques/AML.T0054 |

### Data Sources

| Table | Solution |
| --- | --- |
| `CopilotActivity` | Microsoft Sentinel - Microsoft Copilot data connector |

---

## KQL Query

### Defender XDR

#### Detected jailbreak messages

```kql
CopilotActivity
| where RecordType == "CopilotInteraction"
| extend LLMData = parse_json(LLMEventData)
| mv-expand Message = LLMData.Messages
| extend JailbreakDetected = tobool(Message.JailbreakDetected)
| where JailbreakDetected == true
//| project TimeGenerated, ActorName, AppHost, AIModelName, MessageId = tostring(Message.Id), IsPrompt = tobool(Message.isPrompt)
| order by TimeGenerated desc
```

#### Accessed resource entries

I have also come across another log entry.

```kql
CopilotActivity
| extend Parsed = parse_json(LLMEventData)
| mv-expand Resource = Parsed.AccessedResources
| extend Action = tostring(parse_json(Resource.Action))
| extend Id = tostring(parse_json(Resource.id))
| extend Name = tostring(parse_json(Resource.Name))
| extend Type = tostring(parse_json(Resource.Type))
| project TimeGenerated, Action, Id, Name, Type, SrcIpAddr, Workload, AppHost, AppIdentity
| where Name == @"JailBreak"
```





