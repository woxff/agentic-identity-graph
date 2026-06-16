from .graph_model import has_relation, outgoing_targets, relationship_path
from .schemas import AuthorizationRequest, AuthorizationResponse


SENSITIVE_ACTIONS = {"write", "delete", "admin"}
BLOCKING_RISK_SIGNALS = {
    "prompt_injection_detected",
    "jailbreak_detected",
    "tool_output_manipulation_detected",
    "credential_exfiltration_attempt",
}


def authorize(graph, request: AuthorizationRequest) -> AuthorizationResponse:
    reasons: list[str] = []
    graph_paths: list[list[str]] = []

    def deny(reason: str) -> AuthorizationResponse:
        reasons.append(reason)
        return AuthorizationResponse(
            decision="deny",
            effective_identity=build_effective_identity(graph, request),
            reasons=reasons,
            graph_paths=[path for path in graph_paths if path],
        )

    required_nodes = [
        request.user_id,
        request.org_id,
        request.agent_id,
        request.tool_id,
        request.connector_id,
        request.data_space_id,
    ]

    missing = [node for node in required_nodes if node not in graph]
    if missing:
        return deny(f"Unknown graph node(s): {', '.join(missing)}")

    if not has_relation(graph, request.user_id, request.org_id, "member_of"):
        return deny("User is not a member of the requested org")
    reasons.append("User belongs to requested org")
    graph_paths.append([request.user_id, request.org_id])

    if not has_relation(graph, request.agent_id, request.org_id, "belongs_to"):
        return deny("Agent does not belong to requested org")
    reasons.append("Agent belongs to requested org")
    graph_paths.append([request.agent_id, request.org_id])

    if not has_relation(graph, request.user_id, request.agent_id, "can_invoke"):
        return deny("User is not allowed to invoke the requested agent")
    reasons.append("User can invoke agent")
    graph_paths.append([request.user_id, request.agent_id])

    if not has_relation(graph, request.agent_id, request.tool_id, "allowed_tool"):
        return deny("Agent is not allowed to use requested tool")
    reasons.append("Agent is allowed to use requested tool")
    graph_paths.append([request.agent_id, request.tool_id])

    if not has_relation(graph, request.tool_id, request.connector_id, "uses_connector"):
        return deny("Tool is not bound to requested connector")
    reasons.append("Tool is bound to requested connector")
    graph_paths.append([request.tool_id, request.connector_id])

    if not has_relation(graph, request.tool_id, request.data_space_id, "accesses"):
        return deny("Tool is not approved for requested data-space")
    reasons.append("Tool is approved for requested data-space")
    graph_paths.append([request.tool_id, request.data_space_id])

    expected_action = graph.nodes[request.tool_id].get("action")
    if expected_action and expected_action != request.action:
        return deny(f"Requested action '{request.action}' does not match tool action '{expected_action}'")
    reasons.append("Requested action matches tool capability")

    required_scopes = set()
    required_scopes.update(outgoing_targets(graph, request.connector_id, "requires_scope"))
    required_scopes.update(outgoing_targets(graph, request.tool_id, "requires_scope"))

    provided_scopes = set(request.delegated_scopes)
    missing_scopes = sorted(required_scopes - provided_scopes)
    if missing_scopes:
        return deny(f"Missing delegated scope(s): {', '.join(missing_scopes)}")

    for scope in required_scopes:
        if not has_relation(graph, request.user_id, scope, "has_scope"):
            return deny(f"User does not have required scope: {scope}")

    reasons.append("Required connector and tool scopes are present")
    graph_paths.extend([relationship_path(graph, request.user_id, scope) for scope in required_scopes])

    risk_intersection = sorted(set(request.risk_signals) & BLOCKING_RISK_SIGNALS)
    if risk_intersection:
        return deny(f"Blocking runtime risk signal(s): {', '.join(risk_intersection)}")

    if request.action in SENSITIVE_ACTIONS:
        if not request.justification or len(request.justification.strip()) < 10:
            return deny("Sensitive action requires a meaningful runtime justification")
        reasons.append("Sensitive action includes runtime justification")

    reasons.append("No blocking runtime risk signals were found")

    return AuthorizationResponse(
        decision="allow",
        effective_identity=build_effective_identity(graph, request),
        reasons=reasons,
        graph_paths=[path for path in graph_paths if path],
    )


def build_effective_identity(graph, request: AuthorizationRequest) -> dict:
    workload_identities = list(outgoing_targets(graph, request.agent_id, "runs_as"))
    required_scopes = sorted(
        outgoing_targets(graph, request.connector_id, "requires_scope")
        | outgoing_targets(graph, request.tool_id, "requires_scope")
    )

    return {
        "user": request.user_id,
        "org": request.org_id,
        "agent": request.agent_id,
        "workload": workload_identities[0] if workload_identities else None,
        "tool": request.tool_id,
        "connector": request.connector_id,
        "data_space": request.data_space_id,
        "action": request.action,
        "required_scopes": required_scopes,
        "provided_delegated_scopes": sorted(request.delegated_scopes),
        "session": request.session_id,
    }
