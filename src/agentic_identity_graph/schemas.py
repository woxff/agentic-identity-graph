from typing import Literal

from pydantic import BaseModel, Field


ActionType = Literal["read", "write", "delete", "admin"]
Decision = Literal["allow", "deny"]


class AuthorizationRequest(BaseModel):
    user_id: str = Field(..., examples=["user:sam"])
    org_id: str = Field(..., examples=["org:salesforce"])
    agent_id: str = Field(..., examples=["agent:forecast-assistant"])
    tool_id: str = Field(..., examples=["tool:crm-read-account"])
    connector_id: str = Field(..., examples=["connector:salesforce-crm"])
    data_space_id: str = Field(..., examples=["dataspace:sales"])
    action: ActionType = Field(..., examples=["read"])
    delegated_scopes: list[str] = Field(default_factory=list, examples=[["scope:crm.read"]])
    session_id: str | None = Field(default=None, examples=["session:abc123"])
    justification: str | None = Field(default=None, examples=["User requested account summary"])
    risk_signals: list[str] = Field(
        default_factory=list,
        examples=[["prompt_injection_detected"]],
        description="Runtime risk signals observed before tool execution."
    )


class AuthorizationResponse(BaseModel):
    decision: Decision
    effective_identity: dict
    reasons: list[str]
    graph_paths: list[list[str]]
