# MDE Attack Surface Reduction Rule State

## Query Information

### Description

Use the below query to retrieve information about the state of the individual Attack Surface Reduction rules by using the [DeviceTvmInfoGathering](https://learn.microsoft.com/en-us/microsoft-365/security/defender/advanced-hunting-devicetvminfogathering-table?view=o365-worldwide) table from Microsoft Defender Threat and Vulnerability Management. 

#### References


### Microsoft Defender XDR

ASR Rule state overview

```Kusto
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

ASR Rule state overview - another approach showing the ASR policy names 

```Kusto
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