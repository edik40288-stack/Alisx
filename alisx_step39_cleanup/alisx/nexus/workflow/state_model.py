from __future__ import annotations

"""Canonical workflow/state-machine data model.

This package owns workflow-level state reasoning.  The older
``state_graph_engine`` remains the broad state-surface mapper; this layer turns
captured requests into ordered business workflows, role matrices and broken
transition candidates.  Do not recreate workflow, role-matrix, or broken-step
logic elsewhere: consume ``WORKFLOW_STATE_MACHINE.json`` instead.
"""

from dataclasses import asdict, dataclass, field
from typing import Any
import time


@dataclass(slots=True)
class WorkflowState:
    state_id: str
    role: str
    account_key: str
    markers: list[str] = field(default_factory=list)
    evidence_endpoints: list[str] = field(default_factory=list)
    confidence: float = 0.5

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class WorkflowAction:
    action_id: str
    action_type: str
    method: str
    endpoint: str
    role: str
    account_key: str
    request_id: str
    source: str
    status: int | None = None
    object_refs: list[str] = field(default_factory=list)
    state_before: str = "unknown"
    state_after: str = "unknown"
    markers: list[str] = field(default_factory=list)
    index: int = 0
    actor_id: str = ""
    tenant_id: str = ""
    workspace_id: str = ""

    @property
    def allowed_like_success(self) -> bool:
        return self.status is not None and 200 <= int(self.status) < 400

    @property
    def is_mutation(self) -> bool:
        return self.method.upper() in {"POST", "PUT", "PATCH", "DELETE"}

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class WorkflowTransition:
    transition_id: str
    source_state: str
    target_state: str
    action_type: str
    endpoint: str
    role: str
    account_key: str
    request_id: str
    status: int | None
    prerequisite_states: list[str] = field(default_factory=list)
    missing_prerequisites: list[str] = field(default_factory=list)
    evidence: dict[str, Any] = field(default_factory=dict)
    risk: str = "low"
    priority: int = 0
    actor_id: str = ""
    tenant_id: str = ""
    workspace_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class RoleMatrixEntry:
    endpoint: str
    action_type: str
    method: str
    roles_seen: list[str]
    success_roles: list[str]
    denied_roles: list[str]
    status_by_role: dict[str, list[int]] = field(default_factory=dict)
    asymmetry_score: int = 0
    evidence_request_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class WorkflowFinding:
    finding_id: str
    finding_type: str
    title: str
    severity_hint: str
    confidence: float
    endpoint: str
    roles: list[str]
    evidence: dict[str, Any]
    replay_required: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)




@dataclass(slots=True)
class WorkflowSession:
    session_id: str
    actor_id: str
    role: str
    account_key: str
    tenant_id: str = ""
    workspace_id: str = ""
    scope_key: str = "global"
    action_ids: list[str] = field(default_factory=list)
    request_ids: list[str] = field(default_factory=list)
    states: list[str] = field(default_factory=list)
    object_refs: list[str] = field(default_factory=list)
    endpoints: list[str] = field(default_factory=list)
    confidence: float = 0.5

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class WorkflowSnapshot:
    snapshot_id: str
    action_id: str
    request_id: str
    phase: str
    actor_id: str
    role: str
    account_key: str
    state_id: str
    object_refs: list[str] = field(default_factory=list)
    tenant_id: str = ""
    workspace_id: str = ""
    status: int | None = None
    markers: list[str] = field(default_factory=list)
    confidence: float = 0.5

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class WorkflowScenarioStep:
    step_id: str
    session_id: str
    order: int
    actor_id: str
    role: str
    request_id: str
    endpoint: str
    method: str
    action_type: str
    business_phrase: str
    state_before: str
    state_after: str
    object_changed: bool
    object_refs: list[str] = field(default_factory=list)
    risk_boundary: str = "workflow_boundary"
    expected_actor_role: str = "unknown"
    success: bool = False
    confidence: float = 0.5

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class WorkflowStateMachineResult:
    generated_at: float
    request_count: int
    action_count: int
    state_count: int
    transition_count: int
    states: list[WorkflowState]
    actions: list[WorkflowAction]
    transitions: list[WorkflowTransition]
    role_matrix: list[RoleMatrixEntry]
    findings: list[WorkflowFinding]
    sessions: list[WorkflowSession] = field(default_factory=list)
    state_snapshots: list[WorkflowSnapshot] = field(default_factory=list)
    scenario_steps: list[WorkflowScenarioStep] = field(default_factory=list)
    next_best_actions: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def empty_result(request_count: int = 0) -> WorkflowStateMachineResult:
    return WorkflowStateMachineResult(
        generated_at=time.time(),
        request_count=request_count,
        action_count=0,
        state_count=0,
        transition_count=0,
        states=[],
        actions=[],
        transitions=[],
        role_matrix=[],
        findings=[],
        sessions=[],
        state_snapshots=[],
        scenario_steps=[],
        next_best_actions=["Capture ordered attacker/victim workflows with signup, invite, role, upload and object-access steps."],
    )
