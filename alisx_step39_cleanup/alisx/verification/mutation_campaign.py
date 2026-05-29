from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any
from urllib.parse import urljoin, urlparse, parse_qsl
import copy
import json
import os
import re


from alisx.core.decision_contract import EvidenceRef, FinalStatus, VerificationAttempt, stable_id
from alisx.executor.unified_executor import UnifiedExecutor, ExecutionMode
from .door_model import Door, DoorCampaignPolicy
from .keyring import Key, KeyringGenerator
from .key_success_memory import KeySuccessMemory


@dataclass(frozen=True)
class CampaignResult:
    door: Door
    keys: list[Key]
    attempts: list[VerificationAttempt]
    stopped_reason: str = ""
    strong_signal_observed: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "door": self.door.to_dict(),
            "keys": [k.to_dict() for k in self.keys],
            "attempts": [a.to_dict() for a in self.attempts],
            "stopped_reason": self.stopped_reason,
            "strong_signal_observed": self.strong_signal_observed,
            "metadata": dict(self.metadata),
        }



class CampaignRouteController:
    """Progress-aware scheduler for Door -> Keyring campaigns.

    It preserves broad keyrings, but prevents a door from spending budget on
    semantically identical probes or on long no-progress streaks.  Progress is
    measured by new evidence: next links, owner/private/capability markers,
    status classes, state fields, and new business-impact hints.
    """

    def __init__(self, door: Door, budget: Any) -> None:
        self.door = door
        self.budget = budget
        self.semantic_counts: dict[str, int] = {}
        self.signals_seen: set[str] = set()
        self.no_progress_streak = 0
        self.total_considered = 0
        self.total_skipped_duplicate = 0

    def should_skip_key(self, key: Key) -> tuple[bool, str]:
        sig = self.semantic_signature(key)
        count = self.semantic_counts.get(sig, 0)
        max_repeats = max(1, int(getattr(self.budget, "max_semantic_repeats", 2)))
        if count >= max_repeats:
            self.total_skipped_duplicate += 1
            return True, "semantic_duplicate_budget_exhausted"
        self.semantic_counts[sig] = count + 1
        self.total_considered += 1
        return False, ""

    def should_stop_for_no_progress(self, attempts_count: int, cap: int, *, weak: bool, strong: bool) -> bool:
        if strong:
            return False
        minimum = max(1, int(getattr(self.budget, "min_mutations_per_door", 1)))
        if attempts_count < minimum:
            return False
        # Weak branches are allowed to explore until the adaptive cap, but not
        # indefinitely when they stop producing new signals.
        limit = max(1, int(getattr(self.budget, "no_progress_attempt_limit", 5)))
        if weak:
            limit += 2
        return self.no_progress_streak >= limit and attempts_count >= min(cap, minimum)

    def observe(self, key: Key, data: dict[str, Any], *, chain_attempts: list[VerificationAttempt] | None = None) -> tuple[bool, list[str]]:
        new_signals: list[str] = []
        for signal in self.signals_from(key, data):
            if signal not in self.signals_seen:
                self.signals_seen.add(signal)
                new_signals.append(signal)
        for attempt in chain_attempts or []:
            payload = (attempt.details or {}).get("execution_result") or {}
            if isinstance(payload, dict):
                for signal in self.signals_from(key, payload, chain=True):
                    if signal not in self.signals_seen:
                        self.signals_seen.add(signal)
                        new_signals.append(signal)
        progressed = bool(new_signals)
        if progressed:
            self.no_progress_streak = 0
        else:
            self.no_progress_streak += 1
        return progressed, new_signals

    def semantic_signature(self, key: Key) -> str:
        req = key.request or {}
        method = str(req.get("method") or "GET").upper()
        url = str(req.get("url") or req.get("endpoint") or req.get("path") or "")
        # Keep path, drop low-value cache busters so equivalent probes collapse.
        parsed = urlparse(url)
        path = parsed.path or url
        params = dict(parse_qsl(parsed.query, keep_blank_values=True))
        for noisy in ("_", "ts", "timestamp", "cache", "cacheBust", "nonce", "rnd"):
            params.pop(noisy, None)
        body = req.get("json") if isinstance(req.get("json"), dict) else req.get("body")
        body_shape = self._body_shape(body)
        actor = str(req.get("role") or key.role or "attacker").lower()
        obj = self._object_hint(req)
        state = self._state_hint(req)
        return stable_id({
            "family": key.family,
            "mutation_type": key.mutation_type,
            "key_name": key.name if key.name.startswith(("workflow_", "graphql_")) else key.mutation_type,
            "actor": actor,
            "method": method,
            "path": path,
            "params": sorted(params.items()),
            "object": obj,
            "state": state,
            "body_shape": body_shape,
        }, prefix="semdedup")

    def signals_from(self, key: Key, data: dict[str, Any], *, chain: bool = False) -> list[str]:
        out: list[str] = []
        status = self._status_code(data)
        if isinstance(status, int):
            out.append(f"status_class:{status//100}xx")
            if status in {401, 403, 404, 409, 422, 429}:
                out.append(f"gate:{status}")
            elif status < 400:
                out.append("allowed_response")
        body = self._body_text(data).lower()
        for marker in ("next", "href", "url", "owner", "victim", "tenant", "workspace", "role", "verified", "approved", "discount", "total", "wallet", "secret", "private", "internal_key", "graphql", "websocket"):
            if marker in body:
                out.append(f"marker:{marker}")
        for link in self._extract_next_values(data):
            out.append(f"next:{urlparse(link).path or link}")
        js = self._json_body(data)
        if isinstance(js, dict):
            for key_name in ("state", "status", "verified", "role", "owner", "owner_id", "tenant_id", "workspace_id", "discount", "total", "next"):
                if key_name in js:
                    out.append(f"field:{key_name}:{str(js.get(key_name))[:80]}")
        if chain:
            out.append("chain_progress")
        return out

    def _object_hint(self, req: dict[str, Any]) -> str:
        candidates: list[str] = []
        for k in ("object_id", "id", "user_id", "account_id", "tenant_id", "workspace_id", "project_id", "order_id", "invoice_id"):
            v = req.get(k)
            if v is not None:
                candidates.append(f"{k}={v}")
        url = str(req.get("url") or "")
        candidates.extend(re.findall(r"/(?:[A-Za-z0-9_-]*?)(\d{2,}|[0-9a-fA-F-]{8,})(?=/|$|[?&#])", url)[:5])
        return "|".join(candidates[:8])

    def _state_hint(self, req: dict[str, Any]) -> str:
        chunks = [str(req.get("url") or ""), str(req.get("body") or "")]
        if isinstance(req.get("json"), dict):
            chunks.append(json.dumps(req.get("json"), sort_keys=True, default=str)[:500])
        hay = " ".join(chunks).lower()
        states = [m for m in ("draft", "pending", "approved", "paid", "verified", "unverified", "admin", "discount", "checkout", "complete", "final") if m in hay]
        return "|".join(states[:8])

    def _body_shape(self, body: Any) -> Any:
        if isinstance(body, dict):
            return sorted(str(k) for k in body.keys())[:30]
        if isinstance(body, str):
            try:
                parsed = json.loads(body)
                if isinstance(parsed, dict):
                    return sorted(str(k) for k in parsed.keys())[:30]
            except Exception:
                pass
            return f"str:{len(body)}"
        return type(body).__name__

    def _status_code(self, data: dict[str, Any]) -> int | None:
        output = data.get("output") or {}
        adapter = output.get("adapter_result") if isinstance(output, dict) else {}
        raw = None
        if isinstance(adapter, dict):
            raw = adapter.get("status_code") or adapter.get("status")
            if raw is None and isinstance(adapter.get("http_result"), dict):
                http = adapter.get("http_result") or {}
                raw = http.get("status_code") or http.get("status")
                if raw is None and isinstance(http.get("response_metadata"), dict):
                    raw = http["response_metadata"].get("status_code")
            if raw is None and isinstance(adapter.get("response_metadata"), dict):
                raw = adapter["response_metadata"].get("status_code")
        try:
            return int(raw) if raw is not None else None
        except Exception:
            return None

    def _body_text(self, data: dict[str, Any]) -> str:
        output = data.get("output") or {}
        adapter = output.get("adapter_result") if isinstance(output, dict) else {}
        if not isinstance(adapter, dict):
            return ""
        for key in ("body_sample", "body", "response_body", "text"):
            val = adapter.get(key)
            if isinstance(val, str):
                return val
        return ""

    def _json_body(self, data: dict[str, Any]) -> Any:
        text = self._body_text(data)
        if not text:
            return None
        try:
            return json.loads(text)
        except Exception:
            return None

    def _extract_next_values(self, data: dict[str, Any]) -> list[str]:
        body = self._json_body(data)
        values: list[str] = []
        def walk(v: Any) -> None:
            if isinstance(v, dict):
                for k, item in v.items():
                    kl = str(k).lower()
                    if kl in {"next", "link", "href", "url", "path", "endpoint"} and isinstance(item, str):
                        values.append(item)
                    elif kl in {"links", "next_links", "endpoints"} and isinstance(item, list):
                        for x in item:
                            walk(x)
                    else:
                        walk(item)
            elif isinstance(v, list):
                for item in v:
                    walk(item)
            elif isinstance(v, str) and v.startswith(("/", "http://", "https://")):
                values.append(v)
        walk(body)
        out: list[str] = []
        for value in values:
            if value not in out:
                out.append(value)
        return out[:10]

class MutationCampaignRunner:
    """Mandatory Door → Keyring → Mutation Campaign runner."""

    def __init__(self, executor: UnifiedExecutor | None = None, keyring: KeyringGenerator | None = None, policy: DoorCampaignPolicy | None = None) -> None:
        self.executor = executor or UnifiedExecutor()
        self.keyring = keyring or KeyringGenerator()
        self.policy = policy or DoorCampaignPolicy.from_env()

    def run(self, door: Door, *, ctx: dict[str, Any] | None = None, existing_attempts: list[VerificationAttempt] | None = None) -> CampaignResult:
        existing_attempts = list(existing_attempts or [])
        keys = self.keyring.generate(door, ctx or {})
        attempts: list[VerificationAttempt] = []
        budget = door.budget
        route = CampaignRouteController(door, budget)
        existing_campaign_count = sum(1 for a in existing_attempts if bool((getattr(a, "details", {}) or {}).get("door_campaign")))
        # The rule is minimum mutations per door, not minimum total attempts.
        # A weak initial execution/probe does not reduce the required keyring
        # breadth. Only prior campaign keys count toward the minimum.
        needed = max(0, budget.min_mutations_per_door - existing_campaign_count)
        base_cap = min(budget.max_mutations_per_door, budget.max_total_attempts, len(keys))
        adaptive_target = min(max(budget.min_mutations_per_door, int(getattr(budget, "adaptive_signal_min_attempts", 20))), base_cap)
        cap = min(base_cap, needed if needed > 0 else base_cap)
        strong = False
        weak = False
        strongest_key: Key | None = None
        strongest_index = 0
        stop_reason = "budget_exhausted"
        if needed <= 0:
            return CampaignResult(door=door, keys=keys, attempts=[], stopped_reason="minimum_already_satisfied", metadata={"budget": budget.to_dict()})

        for idx, key in enumerate(keys[:base_cap]):
            skip, skip_reason = route.should_skip_key(key)
            if skip:
                continue
            if route.should_stop_for_no_progress(len(attempts), cap, weak=weak, strong=strong):
                stop_reason = "no_progress_budget_complete"
                break
            if len(attempts) >= cap and not strong and not weak:
                stop_reason = "minimum_campaign_complete"
                break
            if len(attempts) >= cap and weak and len(attempts) >= adaptive_target:
                stop_reason = "adaptive_signal_budget_complete"
                break
            result = self.executor.execute({"candidate_id": f"{door.door_id}:{key.name}", "request": key.request, "metadata": {"door": door.to_dict(), "key": key.to_dict(), "adaptive_budget": {"base_cap": base_cap, "current_cap": cap, "adaptive_target": adaptive_target}}}, engine="door_mutation_campaign", mode=self._mode_for_key(door, key))
            result_data = result.to_dict() if hasattr(result, "to_dict") else dict(result or {})
            attempt = self._attempt_from_result(door, key, result, idx)
            attempts.append(attempt)

            chain_attempts = self._follow_response_chain(door, key, result_data, idx, ctx or {})
            if chain_attempts:
                attempts.extend(chain_attempts)

            progressed, progress_signals = route.observe(key, result_data, chain_attempts=chain_attempts)
            key_has_weak = self._weak_signal(result_data, key) or any(self._weak_signal((a.details or {}).get("execution_result") or {}, key) for a in chain_attempts)
            key_has_strong = self._strong_signal(result_data) or any(self._strong_signal((a.details or {}).get("execution_result") or {}) for a in chain_attempts)

            if key_has_weak or progressed:
                weak = True
                if progressed:
                    cap = max(cap, min(base_cap, len(attempts) + max(1, route.no_progress_streak + 3)))
                else:
                    cap = max(cap, adaptive_target)
                self._remember_key(door, key, result_data, signal="weak")

            if key_has_strong:
                strong = True
                if strongest_key is None:
                    strongest_key = key
                    strongest_index = idx
                self._remember_key(door, key, result_data, signal="strong")
                # Do not let one lucky key consume the whole minimum. First make
                # the door see required breadth; if the signal is interesting but
                # not yet conclusive, adaptively extend toward 20 keys.
                if len(attempts) < budget.min_mutations_per_door:
                    cap = max(cap, budget.min_mutations_per_door)
                    continue
                if weak and len(attempts) < adaptive_target:
                    cap = max(cap, adaptive_target)
                    continue
                repeats = max(0, budget.retry_successful_signal - 1)
                for rep in range(repeats):
                    repeat_result = self.executor.execute({"candidate_id": f"{door.door_id}:{key.name}:confirm:{rep+1}", "request": key.request, "metadata": {"door": door.to_dict(), "key": key.to_dict(), "confirm_repeat": rep + 1}}, engine="door_mutation_campaign.confirm", mode=self._mode_for_key(door, key))
                    attempts.append(self._attempt_from_result(door, key, repeat_result, idx, confirm_repeat=rep + 1))
                stop_reason = "strong_signal_confirmed"
                if budget.stop_after_confirmed_per_family:
                    break
                break
        # If an interesting key fired early and the adaptive breadth consumed
        # the loop, still confirm-repeat that specific key. Otherwise a door can
        # show a real 200 signal once, spend the remaining budget on unrelated
        # denials, and remain INCONCLUSIVE only because repeatability was never
        # produced.
        if strongest_key is not None:
            current = sum(1 for a in attempts if ((a.details or {}).get("key") or {}).get("name") == strongest_key.name)
            repeats_needed = max(0, budget.retry_successful_signal - current)
            for rep in range(repeats_needed):
                repeat_result = self.executor.execute({"candidate_id": f"{door.door_id}:{strongest_key.name}:postconfirm:{rep+1}", "request": strongest_key.request, "metadata": {"door": door.to_dict(), "key": strongest_key.to_dict(), "post_confirm_repeat": rep + 1}}, engine="door_mutation_campaign.confirm", mode=self._mode_for_key(door, strongest_key))
                attempts.append(self._attempt_from_result(door, strongest_key, repeat_result, strongest_index, confirm_repeat=rep + 1))
            if repeats_needed:
                stop_reason = "strong_signal_post_confirmed"
        if len(attempts) < needed and keys:
            stop_reason = "keyring_exhausted_before_minimum"
        return CampaignResult(door=door, keys=keys, attempts=attempts, stopped_reason=stop_reason, strong_signal_observed=strong, metadata={"budget": budget.to_dict(), "needed_new_attempts": needed, "adaptive_signal_observed": weak, "adaptive_target": adaptive_target, "base_cap": base_cap, "progress_signals": sorted(route.signals_seen)[:100], "semantic_groups": len(route.semantic_counts), "semantic_duplicates_skipped": route.total_skipped_duplicate, "no_progress_streak": route.no_progress_streak})

    def _mode_for_key(self, door: Door, key: Key) -> ExecutionMode:
        if key.mutation_type == "graphql" or door.is_graphql:
            return ExecutionMode.GRAPHQL_REPLAY
        return ExecutionMode.AUTO

    def _attempt_from_result(self, door: Door, key: Key, result: Any, index: int, *, confirm_repeat: int = 0) -> VerificationAttempt:
        data = result.to_dict() if hasattr(result, "to_dict") else dict(result or {})
        status = FinalStatus.INCONCLUSIVE
        if data.get("status") == "BLOCKED_BY_SCOPE":
            status = FinalStatus.BLOCKED_BY_SCOPE
        elif data.get("status") == "BLOCKED_BY_SAFETY":
            status = FinalStatus.BLOCKED_BY_SAFETY
        # Adapter/network errors inside a campaign are negative evidence for that
        # key, not final DecisionEngine terminal errors. Keep them INCONCLUSIVE
        # so a dead endpoint cannot short-circuit the mandatory multi-key loop.
        refs = []
        output = data.get("output") or {}
        adapter = output.get("adapter_result") if isinstance(output, dict) else {}
        if isinstance(adapter, dict):
            ref_id = adapter.get("evidence_id") or adapter.get("body_hash") or adapter.get("body_sha256") or adapter.get("request_hash")
            if not ref_id and isinstance(adapter.get("response_metadata"), dict):
                ref_id = adapter["response_metadata"].get("body_sha256") or adapter["response_metadata"].get("url")
            if ref_id:
                refs.append(EvidenceRef(ref_id=str(ref_id), kind="campaign_execution", metadata={"key": key.name, "door_id": door.door_id}))
        return VerificationAttempt(
            attempt_id=stable_id({"door": door.door_id, "key": key.name, "index": index, "confirm": confirm_repeat}, prefix="mut"),
            engine="door_mutation_campaign",
            executed_check=bool(data.get("executed_check")),
            status=status,
            evidence_refs=refs,
            reproducibility="repeatable" if confirm_repeat else ("live_executed" if data.get("executed_check") else "dry_run"),
            safety_classification="authorized_lab_boundary",
            details={
                "door_campaign": True,
                "door": door.to_dict(),
                "key": key.to_dict(),
                "key_index": index,
                "confirm_repeat": confirm_repeat,
                "execution_result": data,
                "decision_signals": self._signals_from_execution(data, key),
            },
        )

    def _signals_from_execution(self, data: dict[str, Any], key: Key) -> dict[str, Any]:
        status_code = self._status_code(data)
        allowed_status = isinstance(status_code, int) and status_code < 400
        body = self._body_text(data).lower()
        strong_body = self._strong_signal(data)
        owner_marker = bool(allowed_status and any(m in body for m in ("victim", "foreign", "owner\": \"victim", "account_id\": \"2")))
        private_marker = bool(allowed_status and any(m in body for m in ("secret", "private", "dump", "secretbalance", "internal_key", "email")))
        capability_marker = bool(allowed_status and any(m in body for m in ("wallet_enabled", "approved", "admin", "feature", "capability")))
        return {
            "campaign_key": key.name,
            "campaign_mutation_type": key.mutation_type,
            "campaign_executed": bool(data.get("executed_check")),
            "campaign_status_code": status_code,
            "actual_unauthorized_access": bool(strong_body and key.mutation_type in {"object_swap", "state_bypass", "graphql", "workflow", "auth_bypass"}),
            "state_bypass": bool(strong_body and key.mutation_type in {"state_bypass", "workflow"}),
            "capability_bypass": bool(strong_body and (key.mutation_type == "auth_bypass" or key.name in {"role_admin_probe", "wallet_capability_enabled", "feature_flag_true"} or capability_marker)),
            "owner_marker_observed": owner_marker,
            "private_marker_observed": private_marker,
            "capability_marker_observed": capability_marker,
            "chain_followed": bool((key.metadata or {}).get("chain_follow")),
            "chain_depth": (key.metadata or {}).get("chain_depth"),
        }

    def _strong_signal(self, data: dict[str, Any]) -> bool:
        status_code = self._status_code(data)
        if not bool(data.get("executed_check") and isinstance(status_code, int) and status_code < 400):
            return False
        body = self._body_text(data)
        lowered = body.lower()
        # Do not treat navigation hints such as {"next": ".../secret"}
        # as proof. Strong means the response body itself contains sensitive or
        # capability impact markers, not merely a pointer to another door.
        if '"bug"' in lowered or 'bug:' in lowered:
            return True
        if 'internal_key' in lowered or 'secretbalance' in lowered or '"dump"' in lowered:
            return True
        if 'wallet_enabled' in lowered and 'true' in lowered:
            return True
        if ('"owner"' in lowered and 'victim' in lowered and ('balance' in lowered or 'email' in lowered)):
            return True
        return False

    def _weak_signal(self, data: dict[str, Any], key: Key) -> bool:
        """Interesting but not enough: extend campaign up to adaptive budget.

        2xx alone is not proof anymore. It is only a weak signal unless the
        response contains ownership/private/capability markers. Link/next hints
        trigger chain traversal, not CONFIRMED.
        """
        status_code = self._status_code(data)
        if not bool(data.get("executed_check") and isinstance(status_code, int) and status_code < 400):
            return False
        body = self._body_text(data).lower()
        if self._extract_next_values(data):
            return True
        weak_markers = ('foreign', 'victim', 'owner', 'account_id', 'wallet', 'balance', 'kyc', 'role', 'internal', 'next')
        return any(marker in body for marker in weak_markers)

    def _body_text(self, data: dict[str, Any]) -> str:
        output = data.get("output") or {}
        adapter = output.get("adapter_result") if isinstance(output, dict) else {}
        if not isinstance(adapter, dict):
            return ""
        for key in ("body_sample", "body", "response_body", "text"):
            val = adapter.get(key)
            if isinstance(val, str):
                return val
        http_result = adapter.get("http_result") if isinstance(adapter.get("http_result"), dict) else {}
        for container in (http_result, http_result.get("metadata") if isinstance(http_result.get("metadata"), dict) else {}, http_result.get("response_metadata") if isinstance(http_result.get("response_metadata"), dict) else {}):
            if isinstance(container, dict):
                for key in ("body_sample", "body", "response_body", "text"):
                    val = container.get(key)
                    if isinstance(val, str):
                        return val
        return ""

    def _json_body(self, data: dict[str, Any]) -> Any:
        text = self._body_text(data)
        if not text:
            return None
        try:
            return json.loads(text)
        except Exception:
            return None

    def _extract_next_values(self, data: dict[str, Any]) -> list[str]:
        body = self._json_body(data)
        values: list[str] = []
        def walk(v: Any) -> None:
            if isinstance(v, dict):
                for k, item in v.items():
                    kl = str(k).lower()
                    if kl in {"next", "link", "href", "url", "path", "endpoint"} and isinstance(item, str):
                        values.append(item)
                    elif kl in {"links", "next_links", "endpoints"} and isinstance(item, list):
                        for x in item:
                            if isinstance(x, str):
                                values.append(x)
                            else:
                                walk(x)
                    else:
                        walk(item)
            elif isinstance(v, list):
                for item in v:
                    walk(item)
        walk(body)
        out = []
        for v in values:
            if isinstance(v, str) and v.startswith(("/", "http://", "https://")) and v not in out:
                out.append(v)
        return out[:3]

    def _follow_response_chain(self, door: Door, key: Key, result_data: dict[str, Any], index: int, ctx: dict[str, Any], *, max_depth: int | None = None) -> list[VerificationAttempt]:
        """Follow discovered next/links inside the same key campaign.

        This converts a one-request mutation into a real multi-door probe: an
        empty preflight can expose /probe, /probe can expose /final, and the same
        role/id/state key is re-applied at every hop.
        """
        if max_depth is None:
            try:
                max_depth = int(os.getenv("ALISX_CHAIN_FOLLOW_MAX_DEPTH", "10") or "10")
            except Exception:
                max_depth = 10
        max_depth = max(1, min(max_depth, 32))
        attempts: list[VerificationAttempt] = []
        current_data = result_data
        seen: set[str] = set()
        base_url = str(key.request.get("url") or door.request.get("url") or "")
        for depth in range(1, max_depth + 1):
            next_values = self._extract_next_values(current_data)
            if not next_values:
                break
            progressed = False
            for nxt in next_values:
                url = urljoin(base_url, nxt)
                if url in seen:
                    continue
                seen.add(url)
                req = copy.deepcopy(key.request)
                req["url"] = url
                req["method"] = "GET"
                req.pop("json", None)
                req.pop("body", None)
                try:
                    req = self.keyring._mutate(req, key.name, ctx)  # re-apply same key to the next door
                except Exception:
                    pass
                chain_key = Key(
                    key_id=f"{key.key_id}:chain:{depth}",
                    family=key.family,
                    name=key.name,
                    request=req,
                    role=key.role,
                    mutation_type=key.mutation_type,
                    metadata={**dict(key.metadata or {}), "chain_follow": True, "chain_depth": depth, "chain_from": base_url, "chain_to": url},
                )
                result = self.executor.execute({"candidate_id": f"{door.door_id}:{key.name}:chain:{depth}", "request": req, "metadata": {"door": door.to_dict(), "key": chain_key.to_dict(), "chain_follow": True, "chain_depth": depth}}, engine="door_mutation_campaign.chain", mode=self._mode_for_key(door, chain_key))
                current_data = result.to_dict() if hasattr(result, "to_dict") else dict(result or {})
                attempts.append(self._attempt_from_result(door, chain_key, result, index, confirm_repeat=depth))
                base_url = url
                progressed = True
                if self._strong_signal(current_data):
                    # Confirm the exact dynamic terminal request, not the original
                    # seed door. This prevents false repeatability on chained
                    # mazes where the bug only exists after many changing doors.
                    for rep in range(2):
                        repeat = self.executor.execute({"candidate_id": f"{door.door_id}:{key.name}:chain:{depth}:terminal_confirm:{rep+1}", "request": req, "metadata": {"door": door.to_dict(), "key": chain_key.to_dict(), "chain_follow": True, "chain_depth": depth, "terminal_confirm_repeat": rep + 1}}, engine="door_mutation_campaign.chain.confirm", mode=self._mode_for_key(door, chain_key))
                        attempts.append(self._attempt_from_result(door, chain_key, repeat, index, confirm_repeat=depth + rep + 1))
                    return attempts
                break
            if not progressed:
                break
        return attempts

    def _status_code(self, data: dict[str, Any]) -> int | None:
        output = data.get("output") or {}
        adapter = output.get("adapter_result") if isinstance(output, dict) else {}
        status_code = None
        if isinstance(adapter, dict):
            status_code = adapter.get("status_code")
            if status_code is None and isinstance(adapter.get("http_result"), dict):
                http_result = adapter.get("http_result") or {}
                if isinstance(http_result.get("response_metadata"), dict):
                    status_code = http_result["response_metadata"].get("status_code")
                if status_code is None:
                    status_code = http_result.get("status_code")
            if status_code is None and isinstance(adapter.get("response_metadata"), dict):
                status_code = adapter["response_metadata"].get("status_code")
            if status_code is None:
                raw_status = adapter.get("status")
                if isinstance(raw_status, int):
                    status_code = raw_status
                elif isinstance(raw_status, str) and raw_status.isdigit():
                    status_code = raw_status
        try:
            return int(status_code) if status_code is not None else None
        except Exception:
            return None

    def _remember_key(self, door: Door, key: Key, data: dict[str, Any], *, signal: str) -> None:
        try:
            KeySuccessMemory().record(family=door.family, state=door.state, key_name=key.name, signal=signal, status_code=self._status_code(data), door_id=door.door_id)
        except Exception:
            pass
