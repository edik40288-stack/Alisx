from __future__ import annotations

from alisx.core.noise_control import SurfaceClass, assess_candidate, classify_surface, is_nonce_only_diff
from alisx.verification.scheduler import VerificationScheduler


def test_nonce_only_diff_does_not_create_finding():
    before = {'html': '<input name="csrf" value="a"><script id="__NEXT_DATA__">{"buildId":"1"}</script>'}
    after = {'html': '<input name="csrf" value="b"><script id="__NEXT_DATA__">{"buildId":"2"}</script>'}
    assert is_nonce_only_diff(before, after)
    assessment = assess_candidate({'url': 'https://target/app', 'executable': True}, diff={'only_nonce_diff': True})
    assert assessment.should_create_finding is False
    assert assessment.queue == 'low'


def test_static_auth_public_pages_are_not_high_priority():
    candidates = [
        {'url': 'https://target/login', 'executable': True},
        {'url': 'https://target/_next/static/app.abcdef123456.js', 'executable': True},
        {'url': 'https://target/news', 'executable': True},
    ]
    scheduled = VerificationScheduler().schedule(candidates)
    assert all(item.queue != 'high' for item in scheduled)
    assert classify_surface({'url': 'https://target/login'}) == SurfaceClass.AUTH_PAGE


def test_owner_linked_executable_authenticated_api_prioritized():
    scheduled = VerificationScheduler().schedule([
        {
            'url': 'https://target/api/wallet/123',
            'method': 'GET',
            'executable': True,
            'authenticated': True,
            'owner_markers': ['wallet_123'],
            'capability_markers': ['view_wallet'],
        }
    ])
    assert scheduled[0].queue == 'high'
    assert scheduled[0].priority >= 75


def test_role_differential_without_owner_or_capability_breach_stays_inconclusive():
    scheduled = VerificationScheduler().schedule([
        {'url': 'https://target/api/profile', 'method': 'GET', 'executable': True, 'role_differential': True}
    ])
    assert scheduled[0].final_status_hint == 'INCONCLUSIVE'
