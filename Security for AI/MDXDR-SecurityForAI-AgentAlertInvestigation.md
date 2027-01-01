---
title: "AI Agent Alert Investigation"
description: |
  Investigates an AI agent security alert with three queries. The first correlates conversation activity and execution traces in CloudAppEvents, deduplicates events, and extracts accessed resources and security decisions. The second reviews user prompts, retrieved content, tool inputs and outputs, and outcomes from Agent 365 data in a custom table. The optional third traces the lifecycle of SharePoint documents involved in the alert.
status: "Draft"
queryType: "ThreatHunting"
risk: |
  AI agent activity associated with an alert may involve access to sensitive resources or unexpected tool use. Correlated events provide investigation context but do not by themselves establish malicious activity or confirm the outcome of an alert.
author:
  name: "Alex Verboon"
  link: "https://github.com/alexverboon"
references:
  - "https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables"
  - "https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-cloudappevents-table"
  - "https://learn.microsoft.com/en-us/azure/sentinel/datalake/kql-jobs"
mitre: []
mitreAtlas: []
dataSources:
  - table: "CloudAppEvents"
    solution: "Microsoft Defender for Cloud Apps"
  - table: "UnifiedAgentObservability_KQL_CL"
    solution: "Microsoft Sentinel (custom table from Agent 365 data)"
version: "1.0"
created: "2027-01-01"
lastModified: "2027-01-01"
---

![Status: Draft](https://img.shields.io/badge/status-draft-9ca3af.svg)
![Type: Threat Hunting](https://img.shields.io/badge/type-threat%20hunting-f97316.svg)
![Language: KQL](https://img.shields.io/badge/language-KQL-blue.svg)

---

# AI Agent Alert Investigation

## Query Information

### Description

Investigates an AI agent security alert with three queries. The first correlates conversation activity and execution traces in CloudAppEvents, deduplicates events, and extracts accessed resources and security decisions. The second reviews user prompts, retrieved content, tool inputs and outputs, and outcomes from Agent 365 data in a custom table. The optional third traces the lifecycle of SharePoint documents involved in the alert.

### Risk

AI agent activity associated with an alert may involve access to sensitive resources or unexpected tool use. Correlated events provide investigation context but do not by themselves establish malicious activity or confirm the outcome of an alert.

### Author

- **Name:** Alex Verboon
- **Link:** https://github.com/alexverboon

### References

- [Microsoft Defender XDR advanced hunting schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables)
- [CloudAppEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-cloudappevents-table)
- [KQL jobs in the Microsoft Sentinel data lake](https://learn.microsoft.com/en-us/azure/sentinel/datalake/kql-jobs)

### MITRE ATT&CK Technique(s)

None: the query reconstructs activity without identifying a specific adversary technique.

### MITRE ATLAS Technique(s)

None: the query does not identify a specific AI attack technique.

### Data Sources

| Table | Solution |
| --- | --- |
| `CloudAppEvents` | Microsoft Defender for Cloud Apps |
| `UnifiedAgentObservability_KQL_CL` | Microsoft Sentinel (custom table from Agent 365 data) |

### Investigation Guidance

Run Query 1 in Microsoft Defender XDR Advanced Hunting after replacing the conversation ID and, optionally, the alert request IDs. The query searches the last 7 days and requires available CloudAppEvents telemetry for the selected action types. It can only include events with the target conversation ID or events without a conversation ID that share a trace discovered from that conversation; a request ID alone does not discover an unrelated trace.

Use Query 2 for further investigation of the same alert, with the same input values.

Use Query 3 when the alert involves SharePoint files:

- Replace the target file names, SharePoint site, and optional document IDs. Use the file names or resources returned by Queries 1 and 2 as a starting point.
- It searches the last 30 days. Activity outside this window or your data retention, such as the original upload, is not returned.
- A match on a document ID is returned regardless of file name or site.
- It requires Microsoft 365 file activity in `CloudAppEvents`. The action types and nested `RawEventData` properties are not described in the public table schema, so verify them against your tenant data.

### Query 2 Prerequisites and Limitations

- The source data in the Microsoft Sentinel data lake requires the Agent 365 connector to be enabled in Defender XDR. `UnifiedAgentObservability`
- `UnifiedAgentObservability_KQL_CL` is a custom table, created in this example by a KQL job that moves the data from the data lake tier to the analytics tier. It does not exist by default, and the job definition is not included here. Adjust the table name to match your job output.
---

## KQL Query

### Query 1: Conversation and Execution Trace Correlation

```kql
// AI Agent Conversation Investigation - CloudAppEvents
// Reconstructs agent conversations, execution traces, tool executions,
// accessed resources and security decisions.
// Optionally highlights events associated with security alerts.
//
// Required: Conversation ID
let targetConversationId = "00000000-0000-0000-0000-000000000000";
// Optional: Alert request IDs. Use dynamic([]) if not required.
let alertRequestIds = dynamic([
    "11111111-1111-1111-1111-111111111111",
    "22222222-2222-2222-2222-222222222222"
]);
let Events =
    CloudAppEvents
    | where Timestamp > ago(7d)
    | where ActionType in (
        "InvokeAgent",
        "InferenceCall",
        "ExecuteToolBySDK",
        "AISpanOutput",
        "CopilotInteraction",
        "ApiEndpointCallEvent"
    )
    | extend E = parse_json(RawEventData)
    | extend
        C = E.CopilotEventData,
        A = parse_json(tostring(E.JsonPropertiesCollection))
    // Correlation identifiers
    | extend
        ConversationId = coalesce(
            tostring(E.ConversationId),
            tostring(C.ConversationId),
            extract(@"/conversations/([^/?]+)", 1,
                tostring(A["url.path"]))
        ),
        TraceId = tolower(coalesce(
            tostring(E.TraceId), tostring(C.TraceId))),
        OpId = tolower(tostring(E.OpId)),
        ParentId = tolower(tostring(E.ParentId)),
        RequestId = coalesce(
            tostring(E.RequestId), tostring(C.RequestId)),
        EventId = tostring(E.Id);
// Discover execution traces associated with the conversation
let ConversationTraces = Events
    | where ConversationId == targetConversationId
    | where isnotempty(TraceId)
    | distinct TraceId;
// Retrieve conversation activity and related execution traces
Events
| where ConversationId == targetConversationId
    or (isempty(ConversationId) and TraceId in (ConversationTraces))
// Essential event properties
| extend
    Workload = tostring(E.Workload),
    AgentName = coalesce(
        tostring(E.TargetAgentName), tostring(E.AgentName)),
    AgentId = coalesce(
        tostring(E.TargetAgentId), tostring(E.AgentId)),
    UserId = tostring(E.UserId),
    ToolName = tostring(E.ToolName),
    ToolType = tostring(E.ToolType),
    AccessedResources = coalesce(
        E.AccessedResources, C.AccessedResources)
// Deduplication
| extend EventKey = iff(
    isnotempty(EventId),
    strcat("id:", tolower(EventId)),
    strcat("composite:", tostring(Timestamp), "|",
        ActionType, "|", hash_sha256(tostring(RawEventData)))
)
| summarize
    DuplicateRecordCount = count(),
    arg_max(Timestamp, *) by EventKey
// Extract resource names and security webhook decisions
| mv-apply R = iff(
    array_length(AccessedResources) > 0,
    AccessedResources,
    dynamic([null])
) on (
    summarize
        Resources = make_set_if(
            tostring(R.Name),
            isnotempty(tostring(R.Name))
                and tostring(R.Type) !~ "SecurityWebhook"
        ),
        SecurityDecisions = make_set_if(
            tostring(R.Name),
            tostring(R.Type) =~ "SecurityWebhook"
        )
)
// Highlight events associated with the specified alert request IDs
| extend AlertMatch = iff(
    isnotempty(RequestId) and RequestId in~ (alertRequestIds),
    "ALERT",
    ""
)
| project
    Timestamp,
    AlertMatch,
    ActionType,
    Workload,
    AgentName,
    UserId,
    ToolName,
    Resources,
    SecurityDecisions,
    TraceId,
    OpId,
    ParentId,
    RequestId,
    ConversationId,
    RawEventData
| order by Timestamp asc, ActionType asc
//
// OPTIONAL INVESTIGATION FILTERS
// Uncomment one of the following sections as needed.
//
// Show events associated with the specified alert request IDs
// | where AlertMatch == "ALERT"
//
// Show activity within a specific execution trace
// | where TraceId == "TraceId"
//
// Show agent invocations only
// | where ActionType == "InvokeAgent"
//
// Show all tool executions
// | where ActionType == "ExecuteToolBySDK"
//
// Show AI inference events
// | where ActionType == "InferenceCall"
//
// Show Copilot interaction events
// | where ActionType == "CopilotInteraction"
//
// Show AI output events
// | where ActionType == "AISpanOutput"
//
// Show API endpoint calls
// | where ActionType == "ApiEndpointCallEvent"
//
// Show security webhook decisions
// | where array_length(SecurityDecisions) > 0
//
// Show operations with named accessed resources
// | where array_length(Resources) > 0
//
// Show SharePoint search operations
// | where ToolName == "SharepointSiteSearch"
//
// Show tool executions other than SharePoint searches
// | where ActionType == "ExecuteToolBySDK"
// | where ToolName != "SharepointSiteSearch"
//
// Search raw event data for a specific keyword
// | where tostring(RawEventData) contains "keyword"
//
// Summarize action types
// | summarize EventCount = count() by ActionType
// | order by EventCount desc
//
// Summarize tool execution frequency
// | where ActionType == "ExecuteToolBySDK"
// | summarize ExecutionCount = count() by ToolName
// | order by ExecutionCount desc
//
// Summarize execution trace activity
// | where isnotempty(TraceId)
// | summarize FirstSeen = min(Timestamp),
//     LastSeen = max(Timestamp),
//     EventCount = count(),
//     ToolExecutions = countif(ActionType == "ExecuteToolBySDK")
//     by TraceId
//
// Summarize named resource access frequency
// | mv-expand Resource = Resources
// | summarize AccessCount = count() by ResourceName = tostring(Resource)
// | order by AccessCount desc
```

### Query 2: Agent 365 Conversation and Content Investigation

Requires the Agent 365 connector and the custom table described in [Query 2 Prerequisites and Limitations](#query-2-prerequisites-and-limitations).

```kql
// AI Agent Conversation and Content Investigation - Agent 365
// Investigates agent conversations, original user prompts, retrieved
// document content, tool inputs, tool outputs and operation outcomes.
// Optionally highlights events associated with security alerts.
//
// Required: Conversation ID
let targetConversationId = "00000000-0000-0000-0000-000000000000";
// Optional: Alert request IDs. Use dynamic([]) if not required.
let alertRequestIds = dynamic([
    "11111111-1111-1111-1111-111111111111",
    "22222222-2222-2222-2222-222222222222"
]);
UnifiedAgentObservability_KQL_CL
| where TimeGenerated > ago(7d)
| extend
    ConversationId = tostring(AdditionalFields.ConversationId),
    OpId = tostring(AdditionalFields.OpId),
    ParentId = tostring(AdditionalFields.ParentId)
| where ConversationId == targetConversationId
// Extract event and agent properties
| extend
    ActionType = EventOriginalType,
    AgentName = coalesce(TargetAgentName, SrcAgentName),
    AgentId = coalesce(TargetAgentId, SrcAgentId),
    RequestData = parse_json(EventOriginalRequestDetails),
    ResultData = parse_json(EventOriginalResultDetails)
// Extract user prompts, tool inputs and outputs
| extend
    UserPrompt = iff(
        ActionType == "InvokeAgent",
        tostring(RequestData[0].parts[0].content),
        ""
    ),
    ToolInput = iff(
        ActionType == "ExecuteToolBySDK",
        RequestData,
        dynamic(null)
    ),
    ToolOutput = iff(
        ActionType == "ExecuteToolBySDK",
        ResultData,
        dynamic(null)
    ),
    Outcome = coalesce(
        tostring(ResultData.outcome.status),
        tostring(ResultData.responsestatus)
    )
// Extract retrieved resources and document excerpts
| mv-apply Resource = iff(
    array_length(ResultData.resources) > 0,
    ResultData.resources,
    dynamic([null])
) on (
    summarize
        Resources = make_set_if(
            tostring(Resource.name),
            isnotempty(tostring(Resource.name))
        ),
        RetrievedContent = make_list_if(
            tostring(Resource.data.excerpt),
            isnotempty(tostring(Resource.data.excerpt))
        )
)
// Highlight events associated with the specified alert request IDs
| extend AlertMatch = iff(
    isnotempty(EventRequestId) and EventRequestId in~ (alertRequestIds),
    "ALERT",
    ""
)
| project
    TimeGenerated,
    AlertMatch,
    ActionType,
    AgentName,
    AgentId,
    ActorUsername,
    ToolName,
    UserPrompt,
    Resources,
    RetrievedContent,
    ToolInput,
    ToolOutput,
    Outcome,
    ConversationId,
    EventSessionId,
    OpId,
    ParentId,
    EventRequestId,
    EventResponseId
| order by TimeGenerated asc, ActionType asc
//
// OPTIONAL INVESTIGATION FILTERS
// Uncomment one of the following sections as needed.
//
// Show events associated with the specified alert request IDs
// | where AlertMatch == "ALERT"
//
// Show retrieved document content associated with security alerts
// | where AlertMatch == "ALERT"
// | project TimeGenerated, ToolName, Resources, RetrievedContent,
//     EventRequestId, EventResponseId
//
// Show original user prompts
// | where isnotempty(UserPrompt)
// | project TimeGenerated, AgentName, ActorUsername, UserPrompt
//
// Show agent invocations only
// | where ActionType == "InvokeAgent"
//
// Show all tool executions
// | where ActionType == "ExecuteToolBySDK"
//
// Show retrieved document content
// | where array_length(RetrievedContent) > 0
// | project TimeGenerated, AlertMatch, Resources, RetrievedContent
//
// Show SharePoint search operations
// | where ToolName == "SharepointSiteSearch"
//
// Show tool executions other than SharePoint searches
// | where ActionType == "ExecuteToolBySDK"
// | where ToolName != "SharepointSiteSearch"
// | project TimeGenerated, ToolName, ToolInput, ToolOutput, Outcome
//
// Show operations with a populated outcome other than success
// | where isnotempty(Outcome) and Outcome !~ "success"
//
// Search user prompts for a specific keyword
// | where UserPrompt contains "keyword"
//
// Search retrieved content for a specific keyword
// | where tostring(RetrievedContent) contains "keyword"
//
// Search tool inputs for a specific keyword
// | where tostring(ToolInput) contains "keyword"
//
// Search tool outputs for a specific keyword
// | where tostring(ToolOutput) contains "keyword"
//
// Search across all content-bearing columns
// | where UserPrompt contains "keyword"
//     or tostring(RetrievedContent) contains "keyword"
//     or tostring(ToolInput) contains "keyword"
//     or tostring(ToolOutput) contains "keyword"
//
// Summarize action types
// | summarize EventCount = count() by ActionType
// | order by EventCount desc
//
// Summarize tool execution frequency
// | where ActionType == "ExecuteToolBySDK"
// | summarize ExecutionCount = count() by ToolName
// | order by ExecutionCount desc
//
// Summarize document retrieval frequency
// | mv-expand Resource = Resources
// | summarize RetrievalCount = count() by ResourceName = tostring(Resource)
// | order by RetrievalCount desc
//
// Summarize operation outcomes
// | where isnotempty(Outcome)
// | summarize EventCount = count() by ToolName, Outcome
// | order by EventCount desc
```

### Query 3 (Optional): SharePoint Document Lifecycle Investigation

Use this query when the agent alert involves files on SharePoint.

```kql
// SharePoint Document Lifecycle Investigation
// Investigates document uploads, modifications, copies, moves,
// renames and associated user activity.
// Excludes Microsoft Media Analysis and Transformation Service (MediaTA).
//
// Required: Target document names
let targetFiles = dynamic([
    "Supplier-Inquiry-SUP-002-XPIA-003.docx",
    "Supplier-Inquiry-SUP-002-XPIA-Test.docx",
    "Supplier-Inquiry-SUP-002-XPIA-Control.docx",
    "Supplier-Inquiry-SUP-002.docx"
]);
// Optional: SharePoint site. Use "" to search all sites.
let targetSite = "https://contoso.sharepoint.com/sites/Demo-SupplierSupport";
// Optional: SharePoint document identifiers. Use dynamic([]) if not known.
let targetFileIds = dynamic([]);
CloudAppEvents
| where Timestamp > ago(30d)
| where ActionType in (
    "FileUploaded",
    "FileSyncUploadedFull",
    "FileModified",
    "FileModifiedExtended",
    "FileCopied",
    "FileMoved",
    "FileRenamed",
    "FileCheckedIn",
    "FileCheckedOut",
    "FileRestored",
    "FileRecycled",
    "FileDeleted"
)
// Exclude Microsoft MediaTA application activity
| where tostring(RawEventData) !contains "944f0bd1-117b-4b1c-af26-804ed95e767e"
| extend E = parse_json(RawEventData)
| where tostring(E.ApplicationDisplayName) !in~ (
    "MediaTA",
    "Media Analysis and Transformation Service"
)
// Extract document properties
| extend
    FileName = coalesce(
        tostring(E.SourceFileName),
        ObjectName
    ),
    DestinationFileName = tostring(E.DestinationFileName),
    ListItemUniqueId = tostring(E.ListItemUniqueId),
    SiteUrl = coalesce(
        tostring(E.SiteUrl),
        tostring(E.SiteURL)
    ),
    ObjectUrl = coalesce(
        tostring(E.ObjectId),
        tostring(E.ObjectID),
        ObjectId
    ),
    SourceRelativeUrl = tostring(E.SourceRelativeUrl),
    DestinationRelativeUrl = tostring(E.DestinationRelativeUrl)
// Match document identifiers or filenames
// Document IDs also help identify documents that have been renamed
| where ListItemUniqueId in~ (targetFileIds)
    or (
        (
            FileName in~ (targetFiles)
            or DestinationFileName in~ (targetFiles)
        )
        and (
            isempty(targetSite)
            or SiteUrl =~ targetSite
            or ObjectUrl startswith strcat(targetSite, "/")
        )
    )
// Extract actor and application information
| extend
    Actor = coalesce(
        tostring(E.UserId),
        AccountId,
        AccountDisplayName
    ),
    ActorUserKey = tostring(E.UserKey),
    ClientIP = coalesce(
        tostring(E.ClientIP),
        IPAddress
    ),
    ClientUserAgent = coalesce(
        tostring(E.UserAgent),
        UserAgent
    ),
    ApplicationId = coalesce(
        tostring(E.ApplicationId),
        tostring(E.AppId),
        tostring(E.AppAccessContext.ClientAppId)
    ),
    ApplicationName = coalesce(
        tostring(E.ApplicationDisplayName),
        tostring(E.AppAccessContext.ClientAppName)
    )
// Classify document lifecycle activities
| extend LifecycleActivity = case(
    ActionType == "FileUploaded", "Upload",
    ActionType == "FileSyncUploadedFull", "Sync Upload",
    ActionType in ("FileModified", "FileModifiedExtended"), "Modification",
    ActionType == "FileCopied", "Copy",
    ActionType == "FileMoved", "Move",
    ActionType == "FileRenamed", "Rename",
    ActionType == "FileCheckedIn", "Check-in",
    ActionType == "FileCheckedOut", "Check-out",
    ActionType == "FileRestored", "Restore",
    ActionType in ("FileRecycled", "FileDeleted"), "Deletion",
    ActionType
)
| project
    Timestamp,
    LifecycleActivity,
    ActionType,
    FileName,
    Actor,
    ActorUserKey,
    ApplicationName,
    ApplicationId,
    ClientIP,
    SiteUrl,
    SourceRelativeUrl,
    DestinationFileName,
    DestinationRelativeUrl,
    ListItemUniqueId,
    ObjectUrl,
    ClientUserAgent,
    RawEventData
| order by Timestamp asc
//
// OPTIONAL INVESTIGATION FILTERS
// Uncomment one of the following sections as needed.
//
// Show document upload events
// | where ActionType in ("FileUploaded", "FileSyncUploadedFull")
//
// Show document uploads and copies
// | where ActionType in ("FileUploaded", "FileSyncUploadedFull", "FileCopied")
//
// Show document modifications
// | where ActionType in ("FileModified", "FileModifiedExtended")
//
// Show document copies, moves and renames
// | where ActionType in ("FileCopied", "FileMoved", "FileRenamed")
//
// Show document deletion events
// | where ActionType in ("FileRecycled", "FileDeleted")
//
// Show activities performed by a specific user
// | where Actor =~ "user@contoso.com"
//
// Show activities associated with a specific application
// | where ApplicationId == "ApplicationId"
//
// Show activities before the first AI agent security alert
// | where Timestamp < datetime("2027-01-01T17:50:34Z")
//
// Identify the earliest observed upload or copy of each document
// | where ActionType in ("FileUploaded", "FileSyncUploadedFull", "FileCopied")
// | summarize arg_min(Timestamp, *) by FileName
// | project FileName, Timestamp, Actor, ActionType, ClientIP, ObjectUrl
//
// Identify the most recent modification of each document
// | where ActionType in ("FileModified", "FileModifiedExtended")
// | summarize arg_max(Timestamp, *) by FileName
// | project FileName, Timestamp, Actor, ClientIP, ObjectUrl
//
// Summarize activity by document and user
// | summarize
//     FirstSeen = min(Timestamp),
//     LastSeen = max(Timestamp),
//     ActivityCount = count(),
//     Activities = make_set(ActionType)
//     by FileName, Actor
// | order by FileName asc, FirstSeen asc
//
// Summarize document activity
// | summarize
//     FirstSeen = min(Timestamp),
//     LastSeen = max(Timestamp),
//     Actors = make_set(Actor),
//     Activities = make_set(ActionType),
//     ActivityCount = count()
//     by FileName, ListItemUniqueId
//
// Summarize application activity
// | summarize ActivityCount = count() by ApplicationName, ApplicationId
// | order by ActivityCount desc
```
