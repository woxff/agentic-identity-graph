from src.agentic_identity_graph.authz import authorize
from src.agentic_identity_graph.graph_model import build_identity_graph
from src.agentic_identity_graph.schemas import AuthorizationRequest


def test_allow_read_tool_call():
    graph = build_identity_graph()
    request = AuthorizationRequest(
        user_id="user:sam",
        org_id="org:salesforce",
        agent_id="agent:forecast-assistant",
        tool_id="tool:crm-read-account",
        connector_id="connector:salesforce-crm",
        data_space_id="dataspace:sales",
        action="read",
        delegated_scopes=["scope:crm.read"],
        session_id="session:test-read",
    )

    response = authorize(graph, request)

    assert response.decision == "allow"
    assert "User can invoke agent" in response.reasons


def test_allow_write_with_required_scope_and_justification():
    graph = build_identity_graph()
    request = AuthorizationRequest(
        user_id="user:sam",
        org_id="org:salesforce",
        agent_id="agent:forecast-assistant",
        tool_id="tool:crm-update-account",
        connector_id="connector:salesforce-crm",
        data_space_id="dataspace:sales",
        action="write",
        delegated_scopes=["scope:crm.read", "scope:crm.write"],
        session_id="session:test-write",
        justification="User explicitly approved updating CRM account owner",
    )

    response = authorize(graph, request)

    assert response.decision == "allow"
    assert "Sensitive action includes runtime justification" in response.reasons


def test_deny_prompt_injection_for_sensitive_tool():
    graph = build_identity_graph()
    request = AuthorizationRequest(
        user_id="user:sam",
        org_id="org:salesforce",
        agent_id="agent:forecast-assistant",
        tool_id="tool:crm-update-account",
        connector_id="connector:salesforce-crm",
        data_space_id="dataspace:sales",
        action="write",
        delegated_scopes=["scope:crm.read", "scope:crm.write"],
        session_id="session:test-risk",
        justification="User explicitly approved updating CRM account owner",
        risk_signals=["prompt_injection_detected"],
    )

    response = authorize(graph, request)

    assert response.decision == "deny"
    assert any("Blocking runtime risk signal" in reason for reason in response.reasons)


def test_deny_missing_write_scope():
    graph = build_identity_graph()
    request = AuthorizationRequest(
        user_id="user:sam",
        org_id="org:salesforce",
        agent_id="agent:forecast-assistant",
        tool_id="tool:crm-update-account",
        connector_id="connector:salesforce-crm",
        data_space_id="dataspace:sales",
        action="write",
        delegated_scopes=["scope:crm.read"],
        session_id="session:test-missing-scope",
        justification="User explicitly approved updating CRM account owner",
    )

    response = authorize(graph, request)

    assert response.decision == "deny"
    assert any("Missing delegated scope" in reason for reason in response.reasons)


def test_deny_cross_tenant_user():
    graph = build_identity_graph()
    request = AuthorizationRequest(
        user_id="user:external",
        org_id="org:salesforce",
        agent_id="agent:forecast-assistant",
        tool_id="tool:crm-read-account",
        connector_id="connector:salesforce-crm",
        data_space_id="dataspace:sales",
        action="read",
        delegated_scopes=["scope:crm.read"],
        session_id="session:test-cross-tenant",
    )

    response = authorize(graph, request)

    assert response.decision == "deny"
    assert "User is not a member of the requested org" in response.reasons
