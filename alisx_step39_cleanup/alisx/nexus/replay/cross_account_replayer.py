from __future__ import annotations

from .mutation_replayer import replay_mutation
from .replay_case import ReplayObservation, ReplayRequestSpec
from .envelope_resolver import CanonicalEnvelopeResolver


def build_cross_account_request(
    mutation: ReplayRequestSpec | None,
    actor_hint: str = "victim_or_peer",
    resolver: CanonicalEnvelopeResolver | None = None,
) -> ReplayRequestSpec | None:
    if mutation is None:
        return None
    if resolver is not None:
        recovered = resolver.recover_cross_account(mutation_spec=mutation, actor_hint=actor_hint)
        if recovered:
            return ReplayRequestSpec(
                kind="cross_account_check",
                url=str(recovered.get("url") or mutation.url),
                method=str(recovered.get("method") or mutation.method).upper(),
                headers={str(k): str(v) for k, v in (recovered.get("headers") or {}).items()},
                body=recovered.get("body"),
                actor=str(recovered.get("actor") or actor_hint or "victim_or_peer"),
                source=str(recovered.get("source") or "cross_account_recovered"),
            )
    return ReplayRequestSpec(
        kind="cross_account_check",
        url=mutation.url,
        method=mutation.method,
        headers=dict(mutation.headers),
        body=mutation.body,
        actor=actor_hint or "victim_or_peer",
        source="derived_from_mutation_for_cross_account_comparison",
    )


def replay_cross_account(spec: ReplayRequestSpec | None, *, live: bool = False, timeout: float = 10.0) -> ReplayObservation:
    if spec is None:
        return ReplayObservation(step="cross_account_check", status="MISSING", error="no cross-account request spec available", source="cross_account_replayer")
    return replay_mutation(spec, live=live, timeout=timeout, step="cross_account_check")
