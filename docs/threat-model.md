# Threat Model: Agentic Identity Graph

## Scope

This threat model covers enterprise AI agents that act on behalf of users and call tools, APIs, connectors, and data systems.

## Assets

- User identity and delegated authorization context
- Agent identity and runtime session context
- Workload identity and service credentials
- Connector tokens and required scopes
- Enterprise data spaces and tenant boundaries
- Authorization decision logs and audit events

## Trust boundaries

1. User to agent
2. Agent to tool
3. Tool to connector
4. Connector to enterprise data
5. Agent workload to infrastructure services
6. Runtime request to policy engine

## Example threats

| Threat | Example | Control |
|---|---|---|
| Prompt injection to tool execution | Malicious retrieved content instructs the agent to update CRM records | Runtime risk signal blocks sensitive tools |
| Confused deputy | Agent uses its own broad connector privilege instead of user-scoped delegation | Require user, agent, connector, and scope alignment |
| Stale permissions | User loses CRM write access but token/session still has write authority | Token freshness and permission revalidation |
| Cross-tenant exposure | Agent from one tenant reads another tenant data-space | Org and data-space boundary validation |
| Connector token misuse | Tool reuses connector token outside approved flow | Scope minimization, audit logging, and connector binding |
| Privilege expansion | Low-risk agent invokes high-impact admin tool | Agent-to-tool graph allowlist and sensitive action gating |

## Security requirements

- Every tool call must resolve an effective identity.
- Every connector call must validate required delegated scopes.
- Sensitive actions require justification and runtime auditability.
- Runtime risk signals must be able to deny execution.
- Agent-to-tool relationships must be explicit and deny-by-default.
- Data-space and tenant boundaries must be enforced before execution.
- Authorization decisions must return explainable reasons for allow and deny outcomes.

## Future improvements

- Add OPA/Rego policy evaluation.
- Add token freshness and expiry validation.
- Add Neo4j persistence and Cypher queries.
- Add Cedar/Zanzibar-style relationship-based authorization examples.
- Add OpenTelemetry spans for authorization decisions.
- Add a small web UI to visualize graph relationships and decision paths.
