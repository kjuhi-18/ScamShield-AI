from typing import Literal

from pydantic import BaseModel, Field, model_validator


class URLInvestigationRequest(BaseModel):
    url: str = Field(
        ...,
        min_length=1,
        max_length=2048,
        description="URL to investigate"
    )


class InvestigationDecision(BaseModel):
    """
    Structured decision contract for the bounded autonomous planner.

    The planner may ONLY choose 'run_tool' with a registered tool name or
    'finish' with no tool. It may never supply code, shell commands, URLs,
    or arbitrary tool arguments.
    """

    action: Literal["run_tool", "finish"]
    tool_name: str | None = None
    reason: str = Field(..., min_length=1, max_length=500)
    evidence_gap: str | None = Field(default=None, max_length=500)
    expected_value: str | None = Field(default=None, max_length=500)

    @model_validator(mode="after")
    def validate_action_tool_pairing(self):
        if self.action == "run_tool":
            if not self.tool_name or not self.tool_name.strip():
                raise ValueError(
                    "action='run_tool' requires a non-empty tool_name."
                )
            self.tool_name = self.tool_name.strip()
        elif self.action == "finish":
            if self.tool_name is not None:
                raise ValueError(
                    "action='finish' must not specify a tool_name."
                )
        return self
