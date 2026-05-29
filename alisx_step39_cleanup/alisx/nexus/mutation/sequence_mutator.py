from __future__ import annotations

from .mutation_plan import MutationCandidate, MutationTarget, stable_mutation_id


def generate_sequence_mutations(targets: list[MutationTarget]) -> list[MutationCandidate]:
    out: list[MutationCandidate] = []
    by_role: dict[str, list[MutationTarget]] = {}
    for t in targets:
        by_role.setdefault(t.role, []).append(t)
    for role, seq in by_role.items():
        ordered = seq[:]
        for idx, target in enumerate(ordered):
            if idx > 0:
                out.append(_seq_candidate(target, "skip_previous_step", "test broken state transition", [ordered[idx - 1].request_id, target.request_id], 78))
            out.append(_seq_candidate(target, "repeat_step", "test replay/idempotency boundary", [target.request_id, target.request_id], 64))
            if idx >= 1:
                out.append(_seq_candidate(target, "reverse_order_pair", "test state ordering boundary", [target.request_id, ordered[idx - 1].request_id], 66))
            if target.action_type in {"accept_invite", "invite_user"} or "invite" in target.endpoint.lower():
                out.append(_seq_candidate(target, "reuse_invite_like_step", "test one-time token boundary", [target.request_id, target.request_id], 84))
            if target.action_type in {"verify_email", "publish_object", "change_role"}:
                out.append(_seq_candidate(target, "precondition_replay", "test missing prerequisite transition", [target.request_id], 82))
    return out


def _seq_candidate(target: MutationTarget, operator: str, reason: str, sequence: list[str], priority: int) -> MutationCandidate:
    return MutationCandidate(
        mutation_id=stable_mutation_id(target, "sequence", operator, ">".join(sequence), reason),
        family="sequence",
        operator=operator,
        mutation_reason=reason,
        target=target,
        field_path="workflow.sequence",
        original_preview="captured workflow order",
        mutated_preview=" > ".join(sequence),
        mutated_request={"sequence_request_ids": sequence, "execution_mode": "proof_gate_required"},
        expected_signal="state transition / authorization / side-effect differential",
        priority=priority,
        evidence={"source": "sequence_mutator", "sequence_request_ids": sequence},
    )
