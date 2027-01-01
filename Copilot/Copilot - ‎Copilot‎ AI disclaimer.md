---
title: "Copilot - Copilot AI disclaimer"

description: |
  As the administrator of a Microsoft 365 organization, you can turn on Microsoft 365 Copilot AI disclaimer messages across supported applications. This helps your organization address regulatory requirements and build user trust by making it clear that AI-generated results may be inaccurate. When you turn on this feature, the disclaimer AI-generated content may be inaccurate is displayed in supported apps. An information icon provides a tooltip explaining the organization’s emphasis on accuracy, and admins can add a link to their internal AI policy or use the default Microsoft content.

  The below query retrieves the events when this setting is changed.

status: "Stable"

queryType: "Audit"

risk: |
  Unreviewed changes to the AI disclaimer settings may reduce how clearly users are told that AI-generated content can be inaccurate, or point them to an unintended policy link. A change event does not by itself indicate unauthorized activity or non-compliance.

author:
  name: "Alex Verboon"
  link: "https://github.com/alexverboon"

references:
  - "https://learn.microsoft.com/en-us/microsoft-365/copilot/microsoft-365-ai-disclaimers"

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

# Copilot - Copilot AI disclaimer

## Query Information

### Description

As the administrator of a Microsoft 365 organization, you can turn on Microsoft 365 Copilot AI disclaimer messages across supported applications. This helps your organization address regulatory requirements and build user trust by making it clear that AI-generated results may be inaccurate. When you turn on this feature, the disclaimer AI-generated content may be inaccurate is displayed in supported apps. An information icon provides a tooltip explaining the organization’s emphasis on accuracy, and admins can add a link to their internal AI policy or use the default Microsoft content.

The below query retrieves the events when this setting is changed.

### Risk

Unreviewed changes to the AI disclaimer settings may reduce how clearly users are told that AI-generated content can be inaccurate, or point them to an unintended policy link. A change event does not by itself indicate unauthorized activity or non-compliance.

### Author

- **Name:** Alex Verboon
- **Link:** https://github.com/alexverboon

### References

- [Turn on AI disclaimers in Microsoft 365 Copilot](https://learn.microsoft.com/en-us/microsoft-365/copilot/microsoft-365-ai-disclaimers)

### MITRE ATT&CK Technique(s)

No MITRE ATT&CK technique is mapped. This query audits an administrative setting.

### Data Sources

| Table | Solution |
| --- | --- |
| `CloudAppEvents` | Microsoft Defender for Cloud Apps |

---

## KQL Query

### Defender XDR

```kql
CloudAppEvents
| where ActionType == "UpdatedPolicyConfig"
| extend AuditData = parse_json(RawEventData.AuditData)
| extend UserID = tostring(RawEventData.UserId)
| extend ClientIP = tostring(RawEventData.ClientIP)
| mv-expand Policy = AuditData.Policies
| extend PolicyName = tostring(Policy.PolicyName)
| where PolicyName == "Copilot AI Disclaimer"
| extend Settings = parse_json(tostring(Policy.Settings))
| mv-expand Setting = Settings
| extend 
    SettingName = tostring(Setting.SettingName),
    SettingValue = tostring(Setting.Value)
| summarize
    DisclaimerValue = anyif(toint(SettingValue), SettingName startswith "Choose whether to display"),
    ToolTipURL = anyif(SettingValue, SettingName startswith "Provide a URL")
    by TimeGenerated, PolicyName, UserID, ClientIP
| extend FontWeight = case(
    DisclaimerValue == 0, "standard",
    DisclaimerValue == 1, "bold",
    "unknown"
)
| project TimeGenerated, PolicyName, FontWeight, ToolTipURL, UserID, ClientIP
```

