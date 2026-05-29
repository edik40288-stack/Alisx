from __future__ import annotations

"""Workflow Capture v2 session grouping.

This module is part of the canonical ``alisx.nexus.workflow`` package.  It does
not own identity or object state; it consumes enriched ``WorkflowAction`` rows
from Identity Lab and Object Tracker and groups them into business workflow
sessions.
"""

from collections import defaultdict
from typing import Iterable

from .state_model import WorkflowAction, WorkflowSession


def build_workflow_sessions(actions: Iterable[WorkflowAction]) -> list[WorkflowSession]:
    grouped: dict[tuple[str, str, str], list[WorkflowAction]] = defaultdict(list)
    for action in actions:
        key = (action.actor_id or action.account_key or "unknown_actor", action.role or "unknown", action.workspace_id or action.tenant_id or "global")
        grouped[key].append(action)

    sessions: list[WorkflowSession] = []
    for idx, ((actor_id, role, scope_key), rows) in enumerate(sorted(grouped.items(), key=lambda item: (item[0], min(a.index for a in item[1]))), start=1):
        ordered = sorted(rows, key=lambda a: a.index)
        states = []
        objects = []
        endpoints = []
        for a in ordered:
            states.extend([a.state_before, a.state_after])
            objects.extend(a.object_refs or [])
            endpoints.append(a.endpoint)
        session_id = f"workflow_session_{idx:04d}"
        sessions.append(WorkflowSession(
            session_id=session_id,
            actor_id=actor_id,
            role=role,
            account_key=ordered[0].account_key if ordered else "unknown",
            tenant_id=ordered[0].tenant_id if ordered else "",
            workspace_id=ordered[0].workspace_id if ordered else "",
            scope_key=scope_key,
            action_ids=[a.action_id for a in ordered],
            request_ids=[a.request_id for a in ordered],
            states=list(dict.fromkeys(s for s in states if s))[:40],
            object_refs=list(dict.fromkeys(objects))[:80],
            endpoints=list(dict.fromkeys(endpoints))[:80],
            confidence=min(0.95, 0.45 + 0.06 * len(ordered) + (0.08 if actor_id != "unknown_actor" else 0.0)),
        ))
    return sessions
