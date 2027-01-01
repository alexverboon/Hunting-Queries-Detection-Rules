# Copilot - Copilot AI disclaimer

![KQL](https://img.shields.io/badge/language-KQL-blue.svg)
![Status: Stable](https://img.shields.io/badge/status-stable-brightgreen.svg)

## Query Information

### Description

As the administrator of a Microsoft 365 organization, you can turn on Microsoft 365 Copilot AI disclaimer messages across supported applications. This helps your organization address regulatory requirements and build user trust by making it clear that AI-generated results may be inaccurate. When you turn on this feature, the disclaimer AI-generated content may be inaccurate is displayed in supported apps. An information icon provides a tooltip explaining the organization’s emphasis on accuracy, and admins can add a link to their internal AI policy or use the default Microsoft content.

The below query retrieves the events when this setting is changed. 

#### References

- [Turn on AI disclaimers in Microsoft 365 Copilot](https://learn.microsoft.com/en-us/microsoft-365/copilot/microsoft-365-ai-disclaimers)

### Author

- **Alex Verboon**

## Defender XDR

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

