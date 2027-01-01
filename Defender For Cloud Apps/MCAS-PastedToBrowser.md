---
title: "Defender for Cloud Apps - PastedToBrowser"

description: |
  PastedToBrowser events. Lists CloudAppEvents records with the PastedToBrowser action type where the target URL in the raw event data is exactly https://chatgpt.com/.

status: "Stable"

queryType: "Audit"

risk: |
  Content pasted into an external AI service might include sensitive or confidential data. A matching event does not by itself show that sensitive data was pasted or that the activity violated policy.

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

![Status: Stable](https://img.shields.io/badge/status-stable-22c55e.svg)
![Type: Audit](https://img.shields.io/badge/type-audit-3b82f6.svg)
![Language: KQL](https://img.shields.io/badge/language-KQL-blue.svg)

---

# Defender for Cloud Apps - PastedToBrowser

## Query Information

### Description

PastedToBrowser events. Lists CloudAppEvents records with the PastedToBrowser action type where the target URL in the raw event data is exactly https://chatgpt.com/.

### Risk

Content pasted into an external AI service might include sensitive or confidential data. A matching event does not by itself show that sensitive data was pasted or that the activity violated policy.

### Author

- **Name:** Alex Verboon
- **Link:** https://github.com/alexverboon

### References

- [CloudAppEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-cloudappevents-table)

### MITRE ATT&CK Technique(s)

No MITRE ATT&CK technique is mapped. A paste into a browser-based service alone does not establish adversary behavior.

### Data Sources

| Table | Solution |
| --- | --- |
| `CloudAppEvents` | Microsoft Defender for Cloud Apps |

---

## KQL Query

### Defender XDR

```kql
CloudAppEvents
| where ActionType == @"PastedToBrowser"
| extend TargetUrl = tostring(parse_json(RawEventData)["TargetUrl"])
| where TargetUrl == @"https://chatgpt.com/"
```





