---
title: "AI Agent Alert Investigation"
description: |
  Investigates an AI agent security alert with two queries. The first correlates conversation activity and execution traces in CloudAppEvents, deduplicates events, and extracts accessed resources and security decisions. The second reviews user prompts, retrieved content, tool inputs and outputs, and outcomes from Agent 365 data in a custom table.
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

Investigates an AI agent security alert with two queries. The first correlates conversation activity and execution traces in CloudAppEvents, deduplicates events, and extracts accessed resources and security decisions. The second reviews user prompts, retrieved content, tool inputs and outputs, and outcomes from Agent 365 data in a custom table.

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

Run in Microsoft Defender XDR Advanced Hunting after replacing the alert timestamp, conversation ID, and request ID with values for the investigation. The query searches one hour before and after the timestamp and requires available CloudAppEvents telemetry for the selected action types. It can only include events with the target conversation ID or events without a conversation ID that share a trace discovered from that conversation; a request ID alone does not discover an unrelated trace.

Use Query 2 for further investigation of the same alert, with the same three input values.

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
let targetConversationId = "945641da-f096-4a8d-98f5-25982dbc6178";
// Optional: Alert request IDs. Use dynamic([]) if not required.
let alertRequestIds = dynamic([
    "a79bb254-88d7-4a91-8b9c-53c44779148b",
    "21a99965-fefd-4032-b2ef-dc0664823018"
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
let targetConversationId = "945641da-f096-4a8d-98f5-25982dbc6178";
// Optional: Alert request IDs. Use dynamic([]) if not required.
let alertRequestIds = dynamic([
    "a79bb254-88d7-4a91-8b9c-53c44779148b",
    "21a99965-fefd-4032-b2ef-dc0664823018"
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
