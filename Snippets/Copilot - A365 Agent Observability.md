# Copilot - A365 Agent Observability

![KQL](https://img.shields.io/badge/language-KQL-blue.svg)
![Status: Stable](https://img.shields.io/badge/status-stable-brightgreen.svg)

## Query Information

### Description

AI agents are now part of enterprise teams, handling tasks, tools, and sensitive data. The new Agent 365 connector streams agent prompts, actions, identities, and data access to the Sentinel data lake, giving SecOps a complete view of agent activity. Analysts can use KQL, explore interaction graphs for impact analysis, or deploy MCP-powered agents to spot risky prompts and abnormal behavior.

Requires the A365 Agent Observability Connector for Microsoft Sentinel Data Lake.


#### References

- [Agent 365 connector: Monitor, hunt, and investigate AI agent activity in Microsoft Sentinel](https://techcommunity.microsoft.com/blog/microsoftsentinelblog/agent-365-connector-monitor-hunt-and-investigate-ai-agent-activity-in-microsoft-/4520836)

### Author

- **Alex Verboon**

## Defender XDR

List All Observed AI Agents

```kql
UnifiedAgentObservability
| summarize FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated), 
Executions=count()
 by SrcAgentId, SrcAgentName, SrcAgentDescription
| order by LastSeen desc
```

content

```kql
UnifiedAgentObservability
| extend Content = parse_json(EventOriginalRequestDetails)[0].parts[0].content
| project Content
```

Agent prompt requests and results

```kql
UnifiedAgentObservability
| where isnotempty( TargetAgentName)
| extend Request = parse_json(EventOriginalRequestDetails)[0].parts[0].content
| extend Result = parse_json(EventOriginalResultDetails)[0].parts[0].content
| project TargetAgentName, Request, Result
```kql