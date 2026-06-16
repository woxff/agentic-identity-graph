from fastapi import FastAPI

from .authz import authorize
from .graph_model import build_identity_graph, relationship_path
from .schemas import AuthorizationRequest, AuthorizationResponse

app = FastAPI(
    title="Agentic Identity Graph",
    description="Graph-based runtime authorization for AI agent tool calls.",
    version="0.1.0",
)

GRAPH = build_identity_graph()


@app.get("/")
def root() -> dict:
    return {
        "name": "agentic-identity-graph",
        "description": "Graph-based identity resolution and authorization for AI agents.",
        "docs": "/docs",
    }


@app.get("/graph/entities")
def entities() -> dict:
    return {
        "nodes": [
            {"id": node_id, **attrs}
            for node_id, attrs in sorted(GRAPH.nodes(data=True))
        ],
        "edges": [
            {"source": source, "target": target, **attrs}
            for source, target, attrs in GRAPH.edges(data=True)
        ],
    }


@app.get("/graph/path")
def path(source: str, target: str) -> dict:
    return {"source": source, "target": target, "path": relationship_path(GRAPH, source, target)}


@app.post("/authorize", response_model=AuthorizationResponse)
def authorize_tool_call(request: AuthorizationRequest) -> AuthorizationResponse:
    return authorize(GRAPH, request)
