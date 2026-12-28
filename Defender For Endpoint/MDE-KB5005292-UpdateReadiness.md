---
title: "Microsoft Defender for Endpoint - KB5005292 Update Readiness"

description: |
  Classifies the latest reported sensor version of onboarded Windows devices against specified KB5005292 transition and target versions.

status: "Draft"
queryType: "Audit"

risk: |
  Devices that cannot receive current EDR sensor updates may miss security improvements and have reduced protection.

author:
  name: "Alex Verboon"
  link: "https://github.com/alexverboon"

references:
  - "https://mc.merill.net/message/MC1575673"
  - "https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceinfo-table"
  - "https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-overview"
  - "https://learn.microsoft.com/en-us/kusto/query/parse-version-function"

mitre: []
mitreAtlas: []

dataSources:
  - table: "DeviceInfo"
    solution: "Microsoft Defender for Endpoint"

version: "1.0"
created: "2026-12-28"
lastModified: "2026-12-28"
---

<!-- STATUS: uncomment the badge matching the status above -->
![Status: Draft](https://img.shields.io/badge/status-draft-9ca3af.svg)
<!-- ![Status: In Progress](https://img.shields.io/badge/status-in%20progress-eab308.svg) -->
<!-- ![Status: Stable](https://img.shields.io/badge/status-stable-22c55e.svg) -->
<!-- ![Status: Deprecated](https://img.shields.io/badge/status-deprecated-ef4444.svg) -->

<!-- QUERY TYPE: uncomment the badge matching the queryType above -->
<!-- ![Type: Detection](https://img.shields.io/badge/type-detection-ef4444.svg) -->
<!-- ![Type: Threat Hunting](https://img.shields.io/badge/type-threat%20hunting-f97316.svg) -->
<!-- ![Type: Threat Intelligence](https://img.shields.io/badge/type-threat%20intelligence-a855f7.svg) -->
![Type: Audit](https://img.shields.io/badge/type-audit-3b82f6.svg)
<!-- ![Type: Exposure Management](https://img.shields.io/badge/type-exposure%20management-8b5cf6.svg) -->
<!-- ![Type: Vulnerability](https://img.shields.io/badge/type-vulnerability-eab308.svg) -->

![Language: KQL](https://img.shields.io/badge/language-KQL-blue.svg)

---

# Microsoft Defender for Endpoint - KB5005292 Update Readiness

## Query Information

### Description

Classifies the latest reported sensor version of onboarded Windows devices against specified KB5005292 transition and target versions.

### Risk

Devices that cannot receive current EDR sensor updates may miss security improvements and have reduced protection.

### Author

- **Name:** Alex Verboon
- **Link:** https://github.com/alexverboon

### References

- [Microsoft 365 Message Center archive: MC1575673](https://mc.merill.net/message/MC1575673)
- [DeviceInfo table in the advanced hunting schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceinfo-table)
- [Advanced hunting overview and data retention](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-overview)
- [parse_version()](https://learn.microsoft.com/en-us/kusto/query/parse-version-function)

### MITRE ATT&CK Technique(s)

None.

### MITRE ATLAS Technique(s)

None.

### Data Sources

| Table | Solution |
| --- | --- |
| `DeviceInfo` | Microsoft Defender for Endpoint |

### Investigation Guidance

- This query targets Microsoft Defender advanced hunting. It selects the latest record within the requested 90-day window for each device, then retains onboarded devices on the listed Windows platforms. Devices outside those filters are not assessed.
- The result is a sensor-version classification, not a complete readiness assessment. Check the applicable Windows prerequisite update and KB5005292 update-policy approvals separately, as described in MC1575673.
- Native Defender data is generally available for 30 days; up to 90 days requires eligible licensing and supported retained data. Actual coverage depends on the tenant and available data.
- The Kusto documentation describes `parse_version()`, but its availability in the target Defender advanced hunting environment has not been verified.

---

## KQL Query

```kql
// Microsoft Defender for Endpoint - KB5005292 Update Readiness
let MinimumPrerequisite = parse_version("10.8798.25857.1000");
let LastLCUVersion = parse_version("10.8837.26060.2027");
let FirstStandaloneVersion = parse_version("10.8838.26060.15013");
let TargetVersion = parse_version("10.8839.26080.2007");
DeviceInfo
| where Timestamp > ago(90d)
| summarize arg_max(Timestamp, *) by DeviceId
| where OnboardingStatus == "Onboarded"
| where OSPlatform in~ (
    "Windows10",
    "Windows11",
    "WindowsServer2019",
    "WindowsServer2022",
    "WindowsServer2025"
    )
| extend SensorVersion = parse_version(ClientVersion)
| extend UpdateStatus = case(
    isnull(SensorVersion),
        "Unknown sensor version",
    SensorVersion < MinimumPrerequisite,
        "Prerequisite sensor version missing",
    SensorVersion < LastLCUVersion,
        "Older sensor version - review required",
    SensorVersion == LastLCUVersion,
        "Last LCU sensor version - transition required",
    SensorVersion < FirstStandaloneVersion,
        "Transition status unknown",
    SensorVersion < TargetVersion,
        "Standalone EDR update version reached",
    SensorVersion >= TargetVersion,
        "Target sensor version or newer",
    "Unknown"
    )
| project
    LastSeen = Timestamp,
    DeviceId,
    DeviceName,
    UpdateStatus,
    OSPlatform,
    OSVersion,
    OSBuild,
    OsBuildRevision,
    MachineGroup,
    ClientVersion,
    SensorHealthState
| order by UpdateStatus asc, DeviceName asc
```
