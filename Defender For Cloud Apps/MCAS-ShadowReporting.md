---
title: "Microsoft Defender for Cloud Apps - Shadow IT Reporting"

description: |
  Use the below queries to retrieve Defender for Cloud Apps - shadow discovery information. The first query represents the information as shown in the portal. The second query shows the information per user.

status: "Stable"

queryType: "Audit"

risk: |
  Use of unsanctioned cloud applications may expose organizational data to services that have not been reviewed or approved. A listed application or transfer volume does not by itself indicate unsanctioned use or data loss.

author:
  name: "Alex Verboon"
  link: "https://github.com/alexverboon"

references: []

mitre: []

dataSources:
  - table: "McasShadowItReporting"
    solution: "Microsoft Defender for Cloud Apps"

version: "2.0"
created: "2027-01-01"
lastModified: "2027-01-01"
---

![Status: Stable](https://img.shields.io/badge/status-stable-22c55e.svg)
![Type: Audit](https://img.shields.io/badge/type-audit-3b82f6.svg)
![Language: KQL](https://img.shields.io/badge/language-KQL-blue.svg)

---

# Microsoft Defender for Cloud Apps - Shadow IT Reporting

## Query Information

### Description

Use the below queries to retrieve Defender for Cloud Apps - shadow discovery information. The first query represents the information as shown in the portal. The second query shows the information per user.

> Note that the data in the online portal is refreshed periodically, meaning that you might get different results when running the below queries.

### Risk

Use of unsanctioned cloud applications may expose organizational data to services that have not been reviewed or approved. A listed application or transfer volume does not by itself indicate unsanctioned use or data loss.

### Author

- **Name:** Alex Verboon
- **Link:** https://github.com/alexverboon

### Credits

Kim Oppalfens - @TheWMIGuy

### References

No references are listed.

### MITRE ATT&CK Technique(s)

No MITRE ATT&CK technique is mapped. These queries report cloud application usage rather than adversary behavior.

### Data Sources

| Table | Solution |
| --- | --- |
| `McasShadowItReporting` | Microsoft Defender for Cloud Apps |

---

## KQL Query

### Microsoft Sentinel

#### MCAS Shadow Reporting details by Application

```kql
McasShadowItReporting
| where TimeGenerated > ago (90d)
| where StreamName == "Defender-managed endpoints"
| summarize Totalbytes = sum(TotalBytes), UploadBytes = sum( UploadedBytes), DownloadBytes = sum(DownloadedBytes), Users = make_set(EnrichedUserName), Devices = make_set(MachineName), IPAddresses = make_set(IpAddress)  by AppName, AppScore
| extend TotalDevices = array_length(Devices)
| extend TotalIPAddresses = array_length(IPAddresses)
| extend Totalusers = array_length(Users)
| extend UploadMB = format_bytes(UploadBytes,0,"MB")
| extend TotalTraffic = format_bytes(Totalbytes,0,"MB")
| extend DownloadMB = format_bytes(DownloadBytes,0,"MB")
| project AppName,AppScore, TotalDevices, TotalIPAddresses, Totalusers, TotalTraffic, UploadMB, DownloadMB, IPAddresses, Devices, Users
```

#### MCAS Shadow Reporting details by User

```kql
McasShadowItReporting
| where TimeGenerated > ago (90d)
| where StreamName == "Defender-managed endpoints"
| summarize Totalbytes = sum(TotalBytes), UploadBytes = sum( UploadedBytes), DownloadBytes = sum(DownloadedBytes), Users = make_set(EnrichedUserName), Devices = make_set(MachineName), IPAddresses = make_set(IpAddress) , Apps = make_set(AppName) by EnrichedUserName
| extend TotalDevices = array_length(Devices)
| extend TotalIPAddresses = array_length(IPAddresses)
| extend Totalusers = array_length(Users)
| extend TotalApps = array_length(Apps)
| extend UploadMB = format_bytes(UploadBytes,0,"MB")
| extend TotalTraffic = format_bytes(Totalbytes,0,"MB")
| extend DownloadMB = format_bytes(DownloadBytes,0,"MB")
| project EnrichedUserName, TotalDevices, TotalIPAddresses, Totalusers,TotalApps, TotalTraffic, UploadMB, DownloadMB, IPAddresses, Devices, Users, Apps
```

