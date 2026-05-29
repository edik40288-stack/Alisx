# ALIS X Active Hands

`alisx/nexus/active_hands.py` is the centralized practical verification layer.

It does not replace the existing modules. It reads the current capture, maps the 50 top hands, reuses existing support where it already exists, and generates concrete `PayloadCandidate`-compatible tasks into:

- `ACTIVE_HANDS.json`
- `ACTIVE_HANDS.md`
- `TASK_RUNNER_ACTIVE_HANDS.json`

`TaskRunner` then merges these tasks into the normal execution queue, so all execution still passes through the existing safety gates, CDP fetcher, semantic oracle, rate limits, dangerous-action blocking, and reports.

Safety contract:

- two owned accounts only;
- no bulk enumeration;
- no destructive or money confirmation;
- dangerous workflows are marked `guided` / boundary-only;
- safe read checks use `auto_safe`;
- low-impact mutations use `guarded`.

Golden pipeline position:

`account_state_builder -> active_hands -> active_verify -> wide_hunter -> precision_hunter -> ... -> task_runner`

## 2026-05 hardened build

The layer now generates executable or guided task contracts for all 50 hand families, not just the initial read/ownership set. The new generators cover:

- commerce/pre-payment tampering boundaries;
- workflow replay, step skipping, duplicate-action and race contracts;
- tenant and organization boundary checks;
- identity flows such as verification, reset, 2FA, OAuth and account linking;
- low-rate limit checks;
- upload validation contracts;
- notifications, WebSocket and SSE boundaries;
- webhook signature/replay boundaries;
- replay/JWT boundary contracts;
- proof-confidence scoring tasks.

`guided` means the task is intentionally stopped at a safe boundary unless the operator explicitly allows pre-boundary pressure. `guarded` means TaskRunner may execute it through the normal live-session fetcher while preserving destructive-action blocking and rate limits.
