---
title: "Email Prompt Injection Protection Audit"

description: |
  Lists emails for which Microsoft Defender for Office 365 recorded a Prompt Injection Protection detection method. Returns sender, recipient, verdict, delivery, policy, authentication, and content details, including delivery-time verdicts, to support review of how each email was detected and handled.

status: "Draft"

queryType: "Audit"

risk: |
  Emails containing prompt injection instructions may attempt to manipulate AI assistants or agents that process the message, potentially leading to unintended actions or data exposure. A detection does not confirm that an AI system processed the email or that an attack succeeded.

author:
  name: "Alex Verboon"
  link: "https://github.com/alexverboon"

references:
  - "https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-emailevents-table"
  - "https://atlas.mitre.org/techniques/AML.T0051.001"

mitre: []

mitreAtlas:
  - id: "AML.T0051.001"
    name: "LLM Prompt Injection: Indirect"
    url: "https://atlas.mitre.org/techniques/AML.T0051.001"

dataSources:
  - table: "EmailEvents"
    solution: "Microsoft Defender for Office 365"

version: "1.0"
created: "2027-01-01"
lastModified: "2027-01-01"
---

![Status: Draft](https://img.shields.io/badge/status-draft-9ca3af.svg)
![Type: Audit](https://img.shields.io/badge/type-audit-3b82f6.svg)
![Language: KQL](https://img.shields.io/badge/language-KQL-blue.svg)

---

# Email Prompt Injection Protection Audit

## Query Information

### Description

Lists emails for which Microsoft Defender for Office 365 recorded a Prompt Injection Protection detection method. Returns sender, recipient, verdict, delivery, policy, authentication, and content details, including delivery-time verdicts, to support review of how each email was detected and handled.

### Risk

Emails containing prompt injection instructions may attempt to manipulate AI assistants or agents that process the message, potentially leading to unintended actions or data exposure. A detection does not confirm that an AI system processed the email or that an attack succeeded.

### Author

- **Name:** Alex Verboon
- **Link:** https://github.com/alexverboon

### References

- [EmailEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-emailevents-table)
- [MITRE ATLAS - LLM Prompt Injection: Indirect](https://atlas.mitre.org/techniques/AML.T0051.001)

### MITRE ATLAS Technique(s)

| Technique ID | Title | Link |
| --- | --- | --- |
| AML.T0051.001 | LLM Prompt Injection: Indirect | https://atlas.mitre.org/techniques/AML.T0051.001 |

### Data Sources

| Table | Solution |
| --- | --- |
| `EmailEvents` | Microsoft Defender for Office 365 |

### False Positives and Tuning

Legitimate messages that quote or discuss prompt injection, such as security research or awareness material, might be detected. Review the message before concluding it is malicious.

### Investigation Guidance

- Run in Microsoft Defender XDR Advanced Hunting and select the time range in the portal; the query has no time filter of its own.
- Check `LatestDeliveryLocation` and `LatestDeliveryAction` to determine whether the email is still accessible to the recipient.
- Use `NetworkMessageId` to review the message and related post-delivery activity.
- Passing email authentication does not indicate that the message content is safe.


---

## KQL Query

```kql
// Microsoft Defender XDR - Email Prompt Injection Protection Audit
// Investigates prompt injection detections in Microsoft Defender for Office 365.
EmailEvents
| where DetectionMethods has "Prompt Injection Protection"
| extend
    Detection = parse_json(DetectionMethods),
    Confidence = parse_json(ConfidenceLevel),
    Authentication = parse_json(AuthenticationDetails),
    AdditionalData = parse_json(AdditionalFields),
    OriginalDetection = parse_json(OriginalDetectionMethods),
    OriginalConfidence = parse_json(OriginalConfidenceLevel)
| extend
    PhishDetectionMethods = Detection.Phish,
    SpamDetectionMethods = Detection.Spam,
    PhishConfidenceLevel = tostring(Confidence.Phish),
    SpamConfidenceLevel = tostring(Confidence.Spam),
    SPF = tostring(Authentication.SPF),
    DKIM = tostring(Authentication.DKIM),
    DMARC = tostring(Authentication.DMARC),
    CompAuth = tostring(Authentication.CompAuth),
    TransportRuleGuid = tostring(AdditionalData.TransportRuleGuid),
    OriginalPhishDetectionMethods = OriginalDetection.Phish,
    OriginalSpamDetectionMethods = OriginalDetection.Spam,
    OriginalPhishConfidenceLevel = tostring(OriginalConfidence.Phish),
    OriginalSpamConfidenceLevel = tostring(OriginalConfidence.Spam),
    SenderIP = coalesce(SenderIPv4, SenderIPv6),
    ToRecipients = parse_json(To),
    CcRecipients = parse_json(Cc),
    ReturnPath = column_ifexists("ReturnPath", ""),
    ReturnPathDomain = column_ifexists("ReturnPathDomain", "")
| extend
    OriginalPromptInjectionDetected = iff(
        isempty(OriginalDetectionMethods),
        bool(null),
        OriginalDetectionMethods has "Prompt Injection Protection"),
    HasUrls = UrlCount > 0,
    HasAttachments = AttachmentCount > 0,
    AuthenticationPassed =
        SPF =~ "pass"
        and DKIM =~ "pass"
        and DMARC =~ "pass"
        and CompAuth =~ "pass",
    IsFirstContact = tobool(IsFirstContact)
| project
    Timestamp,
    Subject,
    SenderFromAddress,
    SenderDisplayName,
    SenderMailFromAddress,
    SenderFromDomain,
    SenderMailFromDomain,
    SenderIP,
    ReturnPath,
    ReturnPathDomain,
    RecipientEmailAddress,
    RecipientObjectId,
    RecipientDomain,
    ToRecipients,
    CcRecipients,
    EmailDirection,
    ThreatTypes,
    PhishDetectionMethods,
    PhishConfidenceLevel,
    SpamDetectionMethods,
    SpamConfidenceLevel,
    DeliveryAction,
    DeliveryLocation,
    LatestDeliveryAction,
    LatestDeliveryLocation,
    EmailAction,
    EmailActionPolicy,
    EmailActionPolicyGuid,
    TransportRuleGuid,
    AuthenticationPassed,
    SPF,
    DKIM,
    DMARC,
    CompAuth,
    HasUrls,
    UrlCount,
    HasAttachments,
    AttachmentCount,
    EmailSize,
    EmailLanguage,
    IsFirstContact,
    OriginalPromptInjectionDetected,
    OriginalThreatTypes,
    OriginalPhishDetectionMethods,
    OriginalPhishConfidenceLevel,
    OriginalSpamDetectionMethods,
    OriginalSpamConfidenceLevel,
    EmailClusterId,
    NetworkMessageId,
    InternetMessageId,
    ReportId
| order by Timestamp desc
```
