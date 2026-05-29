from __future__ import annotations

from .mutation_plan import MutationCandidate, MutationTarget, stable_mutation_id


def generate_timing_mutations(targets: list[MutationTarget]) -> list[MutationCandidate]:
    out: list[MutationCandidate] = []
    for target in targets:
        if not _timing_interesting(target):
            continue
        specs = [
            ("parallel_double_submit", "test async race", {"parallelism": 2, "delay_ms": 0}, 86),
            ("parallel_burst_same_request", "test async race", {"parallelism": 5, "delay_ms": 0}, 78),
            ("delayed_confirmation", "test eventual consistency boundary", {"parallelism": 1, "delay_ms": 1500}, 72),
        ]
        for operator, reason, timing_profile, priority in specs:
            out.append(MutationCandidate(
                mutation_id=stable_mutation_id(target, "timing", operator, "timing", reason),
                family="timing",
                operator=operator,
                mutation_reason=reason,
                target=target,
                field_path="timing",
                original_preview="single captured request",
                mutated_preview=str(timing_profile),
                mutated_request={"request_id": target.request_id, "timing_profile": timing_profile, "execution_mode": "proof_gate_required"},
                expected_signal="race/window/timing drift detected by Differential Engine",
                priority=priority,
                evidence={"source": "timing_mutator", "timing_profile": timing_profile},
            ))
    return out


def _timing_interesting(target: MutationTarget) -> bool:
    text = f"{target.endpoint} {target.action_type}".lower()
    markers = ["invite", "role", "upload", "verify", "publish", "billing", "payment", "checkout", "token", "webhook", "create", "delete", "update"]
    return target.method.upper() in {"POST", "PUT", "PATCH", "DELETE"} and any(m in text for m in markers)
