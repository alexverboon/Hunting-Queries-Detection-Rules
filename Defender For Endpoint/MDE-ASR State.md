---
title: "MDE Attack Surface Reduction Rule State"

description: |
  Retrieves the latest Attack Surface Reduction (ASR) configuration reported for onboarded Windows devices. The variants provide a per-device ASR configuration matrix, policy and rule descriptions, or a coverage summary of ASR rule states across reporting devices.

status: "Draft"

queryType: "ExposureManagement"

risk: |
  Devices without ASR data, or rules left in Off or Audit mode, may have reduced protection against commonly abused behaviors. A missing or non-blocked rule state does not by itself confirm exploitation or malicious activity.

author:
  name: "Alex Verboon"
  link: "https://github.com/alexverboon"

references:
  - "https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicetvminfogathering-table"
  - "https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceinfo-table"
  - "https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicetvminfogatheringkb-table"

mitre: []

dataSources:
  - table: "DeviceTvmInfoGathering"
    solution: "Microsoft Defender for Endpoint"
  - table: "DeviceTvmInfoGatheringKB"
    solution: "Microsoft Defender for Endpoint"
  - table: "DeviceInfo"
    solution: "Microsoft Defender for Endpoint"

version: "2.0"
created: "2027-01-01"
lastModified: "2027-01-01"
---

![Status: Draft](https://img.shields.io/badge/status-draft-9ca3af.svg)
![Type: Exposure Management](https://img.shields.io/badge/type-exposure%20management-8b5cf6.svg)
![Language: KQL](https://img.shields.io/badge/language-KQL-blue.svg)

---

# MDE Attack Surface Reduction Rule State

## Query Information

### Description

Use the below queries to retrieve information about the state of individual Attack Surface Reduction rules for onboarded Windows devices using Microsoft Defender Vulnerability Management information.

### Risk

Devices without ASR data, or rules left in Off or Audit mode, may have reduced protection against commonly abused behaviors. A missing or non-blocked rule state does not by itself confirm exploitation or malicious activity.

### Author

- **Name:** Alex Verboon
- **Link:** https://github.com/alexverboon

### References

- [DeviceTvmInfoGathering table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicetvminfogathering-table)
- [DeviceInfo table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceinfo-table)
- [DeviceTvmInfoGatheringKB table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicetvminfogatheringkb-table)

### MITRE ATT&CK Technique(s)

No MITRE ATT&CK technique is mapped. This query measures device security configuration rather than observed adversary behavior.

### Data Sources

| Table | Solution |
| --- | --- |
| `DeviceTvmInfoGathering` | Microsoft Defender for Endpoint |
| `DeviceTvmInfoGatheringKB` | Microsoft Defender for Endpoint |
| `DeviceInfo` | Microsoft Defender for Endpoint |

---

## KQL Query

### ASR Rule State Overview

```kql
// Latest onboarded Windows devices
let WindowsDevices =
    DeviceInfo
    | summarize arg_max(Timestamp, DeviceName, OSPlatform,
        OSVersion, OnboardingStatus, MachineGroup) by DeviceId
    | where OnboardingStatus == "Onboarded"
    | where OSPlatform startswith "Windows"
    | project DeviceId, DeviceName, OSPlatform, OSVersion, MachineGroup;
// Latest reported ASR configuration
let ASRConfiguration =
    DeviceTvmInfoGathering
    | where isnotempty(AdditionalFields.AsrConfigurationStates)
    | project
        Timestamp,
        DeviceId,
        ASRStates = parse_json(tostring(AdditionalFields.AsrConfigurationStates))
    | summarize arg_max(Timestamp, ASRStates) by DeviceId
    | project DeviceId, ASRStates, ASRLastSeen = Timestamp;
// Generate ASR configuration matrix
WindowsDevices
| join kind=leftouter (ASRConfiguration) on DeviceId
| extend ASRDataAvailable = isnotnull(ASRLastSeen)
| extend ASRStates = coalesce(ASRStates, dynamic({}))
| evaluate bag_unpack(ASRStates)
| project-away DeviceId, DeviceId1
| project-reorder DeviceName, OSPlatform, OSVersion,
    MachineGroup, ASRDataAvailable, ASRLastSeen
| order by DeviceName asc
```

### ASR Rule State Overview with ASR Policy Names

```kql
// ASR rule knowledge base
let ASRKnowledgeBase =
    DeviceTvmInfoGatheringKB
    | where Categories has "asr"
    | extend FieldName = tostring(column_ifexists("FieldName", ""))
    | extend AsrRuleName = iff(FieldName startswith_cs "Asr",
        substring(FieldName, 3), FieldName)
    | where isnotempty(AsrRuleName)
    | summarize Description = take_any(Description) by AsrRuleName;
// Latest onboarded Windows devices
let WindowsDevices =
    DeviceInfo
    | summarize arg_max(Timestamp, DeviceName, OSPlatform,
        OSVersion, OnboardingStatus, MachineGroup) by DeviceId
    | where OnboardingStatus == "Onboarded"
    | where OSPlatform startswith "Windows"
    | project DeviceId, DeviceName, OSPlatform, OSVersion, MachineGroup;
// Latest reported ASR configuration
let ASRConfiguration =
    DeviceTvmInfoGathering
    | where isnotempty(AdditionalFields.AsrConfigurationStates)
    | project
        Timestamp,
        DeviceId,
        ASRStates = parse_json(tostring(AdditionalFields.AsrConfigurationStates))
    | summarize arg_max(Timestamp, ASRStates) by DeviceId
    | mv-expand ASRStates
    | mv-expand kind=array ASRStates
    | extend
        AsrRuleName = tostring(ASRStates[0]),
        AsrRuleSetting = tostring(ASRStates[1])
    | where isnotempty(AsrRuleName)
    | join kind=leftouter (ASRKnowledgeBase) on AsrRuleName
    | extend Description = coalesce(Description, AsrRuleName)
    | project
        DeviceId,
        Description,
        AsrRuleSetting,
        ASRLastSeen = Timestamp;
// Generate device-level ASR configuration matrix
WindowsDevices
| join kind=leftouter (ASRConfiguration) on DeviceId
| extend
    Description = coalesce(Description, "ASR Configuration Data"),
    AsrRuleSetting = coalesce(AsrRuleSetting, "No data")
| evaluate pivot(
    Description,
    take_any(AsrRuleSetting),
    DeviceId,
    DeviceName,
    OSPlatform,
    OSVersion,
    MachineGroup,
    ASRLastSeen
)
| extend ASRDataAvailable = isnotnull(ASRLastSeen)
| project-away DeviceId
| project-reorder DeviceName, OSPlatform, OSVersion,
    MachineGroup, ASRDataAvailable, ASRLastSeen
| order by DeviceName asc
```

### ASR Configuration Coverage Summary

```kql
// ASR rule knowledge base
let ASRKnowledgeBase = materialize(
    DeviceTvmInfoGatheringKB
    | where Categories has "asr"
    | extend FieldName = tostring(column_ifexists("FieldName", ""))
    | extend AsrRuleName = iff(FieldName startswith_cs "Asr",
        substring(FieldName, 3), FieldName)
    | where isnotempty(AsrRuleName)
    | summarize Description = take_any(Description) by AsrRuleName
);
// Latest onboarded Windows devices
let WindowsDevices = materialize(
    DeviceInfo
    | summarize arg_max(Timestamp, OSPlatform, OnboardingStatus) by DeviceId
    | where OnboardingStatus == "Onboarded"
    | where OSPlatform startswith "Windows"
    | project DeviceId
);
let TotalWindowsDevices = toscalar(WindowsDevices | count);
// Latest reported ASR configuration
let ASRConfiguration =
    DeviceTvmInfoGathering
    | where isnotempty(AdditionalFields.AsrConfigurationStates)
    | project
        Timestamp,
        DeviceId,
        ASRStates = parse_json(tostring(AdditionalFields.AsrConfigurationStates))
    | summarize arg_max(Timestamp, ASRStates) by DeviceId
    | join kind=inner (WindowsDevices) on DeviceId
    | mv-expand ASRStates
    | mv-expand kind=array ASRStates
    | extend
        AsrRuleName = tostring(ASRStates[0]),
        AsrRuleSetting = tostring(ASRStates[1])
    | where isnotempty(AsrRuleName)
    | where isnotempty(AsrRuleSetting)
    | summarize AsrRuleSetting = take_any(AsrRuleSetting)
        by DeviceId, AsrRuleName;
// Summarize configuration states per ASR rule
let ASRSummary =
    ASRConfiguration
    | summarize
        Block = countif(AsrRuleSetting =~ "Block"),
        Audit = countif(AsrRuleSetting =~ "Audit"),
        Warn = countif(AsrRuleSetting =~ "Warn"),
        Off = countif(AsrRuleSetting =~ "Off"),
        Unknown = countif(AsrRuleSetting =~ "Unknown"),
        Other = countif(AsrRuleSetting !in~ (
            "Block", "Audit", "Warn", "Off", "Unknown")),
        ReportingDevices = count()
        by AsrRuleName;
// Generate ASR coverage summary
ASRKnowledgeBase
| join kind=leftouter (ASRSummary) on AsrRuleName
| extend
    TotalDevices = TotalWindowsDevices,
    Block = coalesce(Block, 0),
    Audit = coalesce(Audit, 0),
    Warn = coalesce(Warn, 0),
    Off = coalesce(Off, 0),
    Unknown = coalesce(Unknown, 0),
    Other = coalesce(Other, 0),
    ReportingDevices = coalesce(ReportingDevices, 0)
| extend
    NoData = TotalDevices - ReportingDevices,
    BlockPercentage = round(100.0 * Block / TotalDevices, 2),
    CoveragePercentage = round(100.0 * ReportingDevices / TotalDevices, 2)
| project
    AsrRuleName,
    Description,
    TotalDevices,
    Block,
    Audit,
    Warn,
    Off,
    Unknown,
    Other,
    NoData,
    BlockPercentage,
    CoveragePercentage
| order by Description asc
```
