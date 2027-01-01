# Defender for Endpoint - Active - Inactive Devices

![KQL](https://img.shields.io/badge/language-KQL-blue.svg)
![Status: Complete](https://img.shields.io/badge/status-complete-brightgreen.svg)

## Query Information

### Description

This query allows to identify active and non-active devices.

#### References

### Author

- **Alex Verboon**

## Defender XDR

```kql
let ActiveThresholdDays = 30;
DeviceInfo
| summarize arg_max(Timestamp, *) by DeviceId
| where OnboardingStatus == "Onboarded"
| join kind=leftouter DeviceTvmInfoGathering
on $left. DeviceId == $right. DeviceId
| extend DaysSinceLastSeen = datetime_diff("day", now(), LastSeenTime)
| extend DynamicTagsArray = iif(isnull(DeviceDynamicTags), 
    dynamic([]), todynamic(DeviceDynamicTags))
| extend State = iif(DaysSinceLastSeen <= ActiveThresholdDays, "🟢 Active", "⚪ Inactive")
| project TimeGenerated, LastSeenTime, DaysSinceLastSeen, State,
          DeviceName, OSPlatform, MachineGroup 

```