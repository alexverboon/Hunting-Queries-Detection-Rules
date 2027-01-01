# Microsoft Copilot Agents - Various Queries

![KQL](https://img.shields.io/badge/language-KQL-blue.svg)
![Status: Work in Progress](https://img.shields.io/badge/status-work--in--progress-yellow.svg)

## Query Information

### Description

#### References

- [Audit Copilot Studio activities in Microsoft Purview](https://learn.microsoft.com/en-us/microsoft-copilot-studio/admin-logging-copilot-studio)

https://learn.microsoft.com/en-us/purview/audit-log-activities#microsoft-365-copilot-admin-activities

### Author

- **Alex Verboon**

## Defender XDR

Create Agent

```kql
CloudAppEvents
| where ActionType == 'BotCreate'
```

```kql
CloudAppEvents
| where ActionType startswith "BotComponentCreate"
```

Publish Agent
```kql
CloudAppEvents
| where ActionType == "BotUpdateOperation-BotPublish"
```
Agent Name Update

```kql
CloudAppEvents
| where ActionType == "BotUpdateOperation-BotNameUpdate"
```
Agents with MCP Tools

```kql
AIAgentsInfo
           | summarize arg_max(Timestamp, *) by AIAgentId
           | where AgentStatus != "Deleted"
           | mvexpand Action = AgentToolsDetails
           | where  Action.action.operationDetails["$kind"] == "ModelContextProtocolMetadata"
           | extend MCPName = tostring(Action.modelDisplayName)
           | summarize MCPTools = make_set(MCPName) by AIAgentName, AIAgentId, EnvironmentId, CreatorAccountUpn
```

```kql
CloudAppEvents
| where ActionType == "AppPublishedToCatalog"
```

```kql
CloudAppEvents
| where ActionType == "BotUpdateOperation-BotShare"
```

Agent - Tools - Read activities

```kql
CopilotActivity
| extend Parsed = parse_json(LLMEventData)
| mv-expand Resource = Parsed.AccessedResources
| extend Action = tostring(parse_json(Resource.Action))
| extend Id = tostring(parse_json(Resource.id))
| extend Name = tostring(parse_json(Resource.Name))
| extend Type = tostring(parse_json(Resource.Type))
| project TimeGenerated, Action, Id, Name, Type, SrcIpAddr, Workload, AppHost, AppIdentity, LLMEventData, Resource 
//| where Action !has "Reason: None"
| sort by TimeGenerated
| where parse_json(Resource)["Action"] == 'Read'
```





CloudAppEvents
| where Application == @"Microsoft Exchange Online"
| where ActionType == @"Send"
| extend Infos = parse_json(RawEventData)
| extend MailDetails = parse_json(Infos.item)
| extend ActorInfoString = tostring(parse_json(Infos.ActorInfoString))
| extend HostAppId = tostring(parse_json(Infos.HostAppId))
| extend MailboxOwnerUPN = tostring(parse_json(Infos.MailboxOwnerUPN))
| extend Appid = tostring(parse_json(Infos.Appid))
//| project TimeGenerated, ActorInfoString, MailDetails, Appid, HostAppId, MailboxOwnerUPN
| where isnotempty( ActorInfoString)

