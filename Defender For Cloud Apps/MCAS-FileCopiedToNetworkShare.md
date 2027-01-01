---
title: "Defender for Cloud Apps - FileCopiedToNetworkShare"

description: |
  File copied to Network Share events. Lists CloudAppEvents records with the FileCopiedToNetworkShare action type and returns the object ID, target file path, previous file name, and file type from the raw event data.

status: "InProgress"

queryType: "Audit"

risk: |
  Files copied to a network share may become accessible to additional users or systems, which can expose sensitive data. A matching event does not by itself indicate malicious activity or data loss.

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

# Defender for Cloud Apps - FileCopiedToNetworkShare

## Query Information

### Description

File copied to Network Share events. Lists CloudAppEvents records with the FileCopiedToNetworkShare action type and returns the object ID, target file path, previous file name, and file type from the raw event data.

### Risk

Files copied to a network share may become accessible to additional users or systems, which can expose sensitive data. A matching event does not by itself indicate malicious activity or data loss.

### Author

- **Name:** Alex Verboon
- **Link:** https://github.com/alexverboon

### References

- [CloudAppEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-cloudappevents-table)

### MITRE ATT&CK Technique(s)

No MITRE ATT&CK technique is mapped. A file copy to a network share alone does not establish adversary behavior.

### Data Sources

| Table | Solution |
| --- | --- |
| `CloudAppEvents` | Microsoft Defender for Cloud Apps |

---

## KQL Query

### Defender XDR

```kql
CloudAppEvents
| where ActionType == @"FileCopiedToNetworkShare"
| extend ObjectId = parse_json(RawEventData)["ObjectId"]
| extend TargetFilePath = parse_json(RawEventData)["TargetFilePath"]
| extend PreviousFileName = parse_json(RawEventData)["PreviousFileName"]
| extend FileType = parse_json(RawEventData)["FileType"]
| project ObjectId, TargetFilePath, PreviousFileName, FileType
```



