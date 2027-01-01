---
title: "MDE - Microsoft Exchange Server version"

description: |
  Finds Exchange servers and correlates them with Exchange version, release date and build name information. The first variant identifies servers by the umworkerprocess.exe process; the second uses Microsoft Defender for Endpoint software inventory data.

status: "Draft"

queryType: "ThreatHunting"

risk: |
  Older or unsupported Exchange versions may be exposed to known exploitation techniques and require prioritization. A version match does not by itself confirm exploitation or a vulnerable configuration.

author:
  name: "Alex Verboon"
  link: "https://github.com/alexverboon"

references:
  - "https://security.microsoft.com/threatanalytics3/4ef1fbc5-5659-4d9b-b32e-97a694475955/overview"
  - "https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table"
  - "https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicetvmsoftwareinventory-table"
  - "https://raw.githubusercontent.com/alexverboon/Hunting-Queries-Detection-Rules/refs/heads/main/ExternalData/exchnage_versions.csv"

mitre: []

dataSources:
  - table: "DeviceProcessEvents"
    solution: "Microsoft Defender for Endpoint"
  - table: "DeviceTvmSoftwareInventory"
    solution: "Microsoft Defender for Endpoint"

version: "2.0"
created: "2027-01-01"
lastModified: "2027-01-01"
---

![Status: Draft](https://img.shields.io/badge/status-draft-9ca3af.svg)
![Type: Threat Hunting](https://img.shields.io/badge/type-threat%20hunting-f97316.svg)
![Language: KQL](https://img.shields.io/badge/language-KQL-blue.svg)

---

# MDE - Microsoft Exchange Server version

## Query Information

### Description

Use the below queries to find Exchange servers and look up the Exchange version information, release date and build name.

### Risk

Older or unsupported Exchange versions may be exposed to known exploitation techniques and require prioritization. A version match does not by itself confirm exploitation or a vulnerable configuration.

### Author

- **Name:** Alex Verboon
- **Link:** https://github.com/alexverboon

### References

- [HAFNIUM - Exchange](https://security.microsoft.com/threatanalytics3/4ef1fbc5-5659-4d9b-b32e-97a694475955/overview)
- [DeviceProcessEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
- [DeviceTvmSoftwareInventory table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicetvmsoftwareinventory-table)
- [Repository Exchange version data](https://raw.githubusercontent.com/alexverboon/Hunting-Queries-Detection-Rules/refs/heads/main/ExternalData/exchnage_versions.csv)

### MITRE ATT&CK Technique(s)

No MITRE ATT&CK technique is mapped. This query identifies software inventory and versions rather than observed adversary behavior.

### Data Sources

| Table | Solution |
| --- | --- |
| `DeviceProcessEvents` | Microsoft Defender for Endpoint |
| `DeviceTvmSoftwareInventory` | Microsoft Defender for Endpoint |

---

## KQL Query

### Microsoft 365 Defender / Microsoft Sentinel

#### Exchange servers by worker process

```kql
// Find exchange servers that run umworkerprocess.exe and then lookup the exchange version information, release date and build name
let exchangeserverioninfo = (externaldata (ProductName:string, ReleaseDate:string, Build_short:string, Build_long:string)
@["https://raw.githubusercontent.com/alexverboon/Hunting-Queries-Detection-Rules/refs/heads/main/ExternalData/exchnage_versions.csv"]
with(format="csv",ignoreFirstRecord=true))
| where ProductName !startswith "#"
| project ProductName,ReleaseDate, Build_long, Build_short;
// exchangeserverioninfo
// Identify Exchange servers with umworkerprocess.exe
DeviceProcessEvents
| where FileName contains "umworkerprocess.exe"
| where FolderPath contains @"\Exchange\Bin\"
| distinct DeviceName,tostring(ProcessVersionInfoProductName), ProcessVersionInfoProductVersion, FolderPath
| join kind=leftouter  exchangeserverioninfo
on $left.ProcessVersionInfoProductVersion == $right. Build_long
```

#### Exchange servers by Defender for Endpoint software inventory

```kql
// Find Exchange servers using Defender for Endpoint Threat and vulnerability inventory data
let exchangeserverioninfo = (externaldata (ProductName:string, ReleaseDate:string, Build_short:string, Build_long:string)
@["https://raw.githubusercontent.com/alexverboon/Hunting-Queries-Detection-Rules/refs/heads/main/ExternalData/exchnage_versions.csv"]
with(format="csv",ignoreFirstRecord=true))
| where ProductName !startswith "#"
| project ProductName,ReleaseDate, Build_long, Build_short;
// Identify Exchange servers based on TVM inventory data
DeviceTvmSoftwareInventory
| where SoftwareVendor contains "Microsoft"
| where SoftwareName == @"exchange_server"
| distinct DeviceName, SoftwareName, SoftwareVendor, SoftwareVersion, OSPlatform, OSVersion, OSArchitecture
| join kind=leftouter  exchangeserverioninfo
on $left.SoftwareVersion == $right. Build_short
| project DeviceName, OSPlatform, OSVersion, OSArchitecture, SoftwareName, SoftwareVersion, ProductName, ReleaseDate, Build_short
```
