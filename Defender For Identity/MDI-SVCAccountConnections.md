# TITLE

![KQL](https://img.shields.io/badge/language-KQL-blue.svg)

![Status: Work in Progress](https://img.shields.io/badge/status-work--in--progress-yellow.svg)
![Status: In Progress](https://img.shields.io/badge/status-in--progress-yellow.svg)
![Status: Complete](https://img.shields.io/badge/status-complete-brightgreen.svg)
![Status: Done](https://img.shields.io/badge/status-done-green.svg)
![Status: Draft](https://img.shields.io/badge/status-draft-lightgrey.svg)
![Status: Planned](https://img.shields.io/badge/status-planned-blue.svg)
![Status: Pending](https://img.shields.io/badge/status-pending-orange.svg)
![Status: Pending Review](https://img.shields.io/badge/status-pending--review-blue.svg)
![Status: Under Review](https://img.shields.io/badge/status-under--review-blue.svg)
![Status: On Hold](https://img.shields.io/badge/status-on--hold-yellow.svg)
![Status: Blocked](https://img.shields.io/badge/status-blocked-red.svg)
![Status: Deprecated](https://img.shields.io/badge/status-deprecated-critical.svg)
![Status: Archived](https://img.shields.io/badge/status-archived-lightgrey.svg)
![Status: Maintenance](https://img.shields.io/badge/status-maintenance-orange.svg)
![Status: Alpha](https://img.shields.io/badge/status-alpha-yellow.svg)
![Status: Beta](https://img.shields.io/badge/status-beta-blue.svg)
![Status: Preview](https://img.shields.io/badge/status-preview-blueviolet.svg)
![Status: Stable](https://img.shields.io/badge/status-stable-brightgreen.svg)
![Status: Experimental](https://img.shields.io/badge/status-experimental-red.svg)
![Status: Testing](https://img.shields.io/badge/status-testing-blue.svg)




## Query Information

### MITRE ATT&CK Technique(s)

| Technique ID | Title    | Link    |
| ---  | --- | --- |
| T1110.003 | Credential Access: Brute Force: Password Spraying | https://attack.mitre.org/techniques/T1110/003/ |

### Description

DESCRIPTION

#### References

### Author

- **Alex Verboon**

## Defender XDR

```kql

IdentityInfo
| where TimeGenerated > ago(30d)
| where Type == @"ServiceAccount"
| summarize arg_max(TimeGenerated,*) by OnPremSid
| project AccountName, AccountDisplayName, AccountUpn, OnPremObjectId
| join kind=leftouter  (IdentityLogonEvents
| where ActionType == @"LogonSuccess"
| where Protocol == @"Ntlm"
| extend TO_DEVICE = parse_json(AdditionalFields)["TO.DEVICE"]
| mv-expand TO_DEVICE
| project AccountName,DeviceName, TargetDeviceName, tostring( TO_DEVICE), Protocol
| extend Destination = coalesce(TargetDeviceName, TO_DEVICE)
| distinct DeviceName, Destination, AccountName, Protocol)
on $left. AccountName == $right. AccountName
| project AccountName,DeviceName, Destination, Protocol
| where AccountName contains "svc_contoso_mailbox"

```

## Sentinel

```kql

IdentityInfo
| where TimeGenerated > ago(30d)
| where Type == @"ServiceAccount"
| summarize arg_max(TimeGenerated,*) by OnPremSid
| project AccountName, AccountDisplayName, AccountUpn, OnPremObjectId, Manager
| join kind=leftouter  (IdentityLogonEvents
| where ActionType == @"LogonSuccess"
| where Protocol == @"Ntlm"
| extend TO_DEVICE = parse_json(AdditionalFields)["TO.DEVICE"]
| mv-expand TO_DEVICE
| project AccountName,DeviceName, TargetDeviceName, tostring( TO_DEVICE), Protocol
| extend Destination = coalesce(TargetDeviceName, TO_DEVICE)
| distinct DeviceName, Destination, AccountName, Protocol)
on $left. AccountName == $right. AccountName
| project AccountName,DeviceName, Destination, Protocol, Manager

```
