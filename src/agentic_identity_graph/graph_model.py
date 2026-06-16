import networkx as nx


def build_identity_graph() -> nx.MultiDiGraph:
    """Build a small enterprise identity graph for an AI agent authorization demo.

    Node naming convention:
      user:*       Human user identity
      org:*        Enterprise tenant/org
      agent:*      AI agent identity
      tool:*       Tool exposed to an agent
      connector:*  Enterprise connector used by a tool
      workload:*   Runtime workload or service identity
      scope:*      Delegated OAuth-style scope
      dataspace:*  Data boundary
      policy:*     Runtime policy object
    """
    graph = nx.MultiDiGraph()

    nodes = {
        "user:sam": {"type": "user", "display": "Sam Chowdhury"},
        "user:external": {"type": "user", "display": "External Contractor"},
        "org:salesforce": {"type": "org", "display": "Salesforce"},
        "org:other": {"type": "org", "display": "Other Tenant"},
        "dataspace:sales": {"type": "dataspace", "classification": "business"},
        "dataspace:finance": {"type": "dataspace", "classification": "sensitive"},
        "agent:forecast-assistant": {"type": "agent", "risk_tier": "medium"},
        "workload:agent-runner": {"type": "workload", "identity": "k8s-sa/agent-runner"},
        "tool:crm-read-account": {"type": "tool", "sensitivity": "low", "action": "read"},
        "tool:crm-update-account": {"type": "tool", "sensitivity": "high", "action": "write"},
        "connector:salesforce-crm": {"type": "connector", "auth_model": "delegated_oauth"},
        "scope:crm.read": {"type": "scope"},
        "scope:crm.write": {"type": "scope"},
        "policy:prompt-injection-block": {"type": "policy"},
        "policy:sensitive-action-justification": {"type": "policy"},
    }

    for node_id, attrs in nodes.items():
        graph.add_node(node_id, **attrs)

    edges = [
        ("user:sam", "org:salesforce", "member_of"),
        ("user:external", "org:other", "member_of"),

        ("user:sam", "agent:forecast-assistant", "can_invoke"),
        ("agent:forecast-assistant", "org:salesforce", "belongs_to"),
        ("agent:forecast-assistant", "workload:agent-runner", "runs_as"),

        ("agent:forecast-assistant", "tool:crm-read-account", "allowed_tool"),
        ("agent:forecast-assistant", "tool:crm-update-account", "allowed_tool"),

        ("tool:crm-read-account", "connector:salesforce-crm", "uses_connector"),
        ("tool:crm-update-account", "connector:salesforce-crm", "uses_connector"),

        ("connector:salesforce-crm", "scope:crm.read", "requires_scope"),
        ("tool:crm-update-account", "scope:crm.write", "requires_scope"),

        ("user:sam", "scope:crm.read", "has_scope"),
        ("user:sam", "scope:crm.write", "has_scope"),

        ("tool:crm-read-account", "dataspace:sales", "accesses"),
        ("tool:crm-update-account", "dataspace:sales", "accesses"),

        ("policy:prompt-injection-block", "tool:crm-update-account", "applies_to"),
        ("policy:sensitive-action-justification", "tool:crm-update-account", "applies_to"),
    ]

    for source, target, relation in edges:
        graph.add_edge(source, target, relation=relation)

    return graph


def has_relation(graph: nx.MultiDiGraph, source: str, target: str, relation: str) -> bool:
    if not graph.has_edge(source, target):
        return False

    edge_data = graph.get_edge_data(source, target) or {}
    return any(data.get("relation") == relation for data in edge_data.values())


def outgoing_targets(graph: nx.MultiDiGraph, source: str, relation: str) -> set[str]:
    targets: set[str] = set()
    for _, target, data in graph.out_edges(source, data=True):
        if data.get("relation") == relation:
            targets.add(target)
    return targets


def relationship_path(graph: nx.MultiDiGraph, source: str, target: str) -> list[str]:
    """Return a simple shortest path if it exists. Empty list means no path."""
    try:
        return nx.shortest_path(graph, source=source, target=target)
    except (nx.NetworkXNoPath, nx.NodeNotFound):
        return []
