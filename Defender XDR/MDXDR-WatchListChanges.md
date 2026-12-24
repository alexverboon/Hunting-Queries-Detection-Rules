---
title: "Defender XDR and Sentinel Watchlist Changes"

description: |
  This query provides a view of all watchlist changes by reviewing related cloud app events
  and correlating watchlist item IDs with Microsoft Sentinel Watchlist records. It summarizes
  the latest event for each change and presents the associated watchlist details.

status: "Stable"

queryType: "Audit"

risk: |
  Unexpected watchlist or watchlist item changes may indicate unauthorized configuration
  activity or misconfiguration. A matching event does not by itself prove malicious activity;
  results should be reviewed in the context of authorization and related account activity.

author:
  name: "Alex Verboon"
  link: "https://github.com/alexverboon"

references:
  - "https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-cloudappevents-table"
  - "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/watchlist"
  - "https://learn.microsoft.com/en-us/azure/sentinel/watchlists"

mitre: []

dataSources:
  - table: "CloudAppEvents"
    solution: "Microsoft Defender XDR / Microsoft Defender for Cloud Apps"
  - table: "Watchlist"
    solution: "Microsoft Sentinel"

version: "2.0"
created: "2026-12-24"
lastModified: "2026-12-24"
---

![Status: Stable](https://img.shields.io/badge/status-stable-22c55e.svg)
![Type: Audit](https://img.shields.io/badge/type-audit-3b82f6.svg)
![Language: KQL](https://img.shields.io/badge/language-KQL-blue.svg)

---

# Defender XDR and Sentinel Watchlist Changes

## Query Information

### Description

This query provides a view of all watchlist changes by reviewing related cloud app events
and correlating watchlist item IDs with Microsoft Sentinel Watchlist records. It summarizes
the latest event for each change and presents the associated watchlist details.

### Risk

Unexpected watchlist or watchlist item changes may indicate unauthorized configuration
activity or misconfiguration. A matching event does not by itself prove malicious activity;
results should be reviewed in the context of authorization and related account activity.

### Author

- **Name:** Alex Verboon
- **Link:** https://github.com/alexverboon

### References

- [CloudAppEvents advanced hunting schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-cloudappevents-table)
- [Watchlist table reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/watchlist)
- [Use Watchlists to Correlate and Enrich Event Data in Microsoft Sentinel](https://learn.microsoft.com/en-us/azure/sentinel/watchlists)

### MITRE ATT&CK Technique(s)

None: no existing or defensible ATT&CK mapping was established for these configuration-audit operations.

### Data Sources

| Table | Solution |
| --- | --- |
| `CloudAppEvents` | Microsoft Defender XDR / Microsoft Defender for Cloud Apps |
| `Watchlist` | Microsoft Sentinel |

### False Positives and Tuning

Expected matches can include approved watchlist creation, update, or deletion operations
performed by administrators or automation. Review the lookback period and correlate results
with change tickets or authorized maintenance.

### Investigation Guidance

Review the account, watchlist name, resource identifiers, watchlist item ID, status, and
correlation ID. Verify whether the change was authorized and compare it with related audit
activity and watchlist inventory.

---

## KQL Query

```kql
let WatchlistEvents = materialize(
    CloudAppEvents
    | where TimeGenerated > ago(30d)
    | where ActionType contains "watchlist"
    | extend
        status = tostring(parse_json(RawEventData)["status"]),
        correlationId = tostring(parse_json(RawEventData)["correlationId"])
    | extend
        SubscriptionId = extract(@"(?i)/subscriptions/([^/]+)", 1, ObjectId),
        ResourceGroup = extract(@"(?i)/resourceGroups/([^/]+)", 1, ObjectId),
        WorkspaceName = extract(@"(?i)/workspaces/([^/]+)", 1, ObjectId),
        WatchlistName = extract(@"(?i)/watchlists/([^/]+)", 1, ObjectId),
        WatchlistItemId = extract(@"(?i)/watchlistitems/([^/]+)", 1, ObjectId)
    | extend WLResourceType = iff(
        isempty(WatchlistItemId), "Watchlist", "WatchlistItem")
    | project
        TimeGenerated, ActionType, WatchlistName, WLResourceType,
        AccountDisplayName, status, SubscriptionId, ResourceGroup,
        WorkspaceName, WatchlistItemId, correlationId
    | summarize arg_max(TimeGenerated, *) by correlationId
);
let RelevantWatchlistItemIds =
    WatchlistEvents
    | where isnotempty(WatchlistItemId)
    | distinct WatchlistItemId;
let WatchlistItems =
    Watchlist
    | where WatchlistItemId in (RelevantWatchlistItemIds)
    | summarize arg_max(TimeGenerated, *) by WatchlistItemId
    | project
        WatchlistId,
        WatchlistItemId,
        WatchlistItemInfo = WatchlistItem;
WatchlistEvents
| join kind=leftouter (WatchlistItems) on WatchlistItemId
| project-away WatchlistItemId
| order by TimeGenerated desc
```
