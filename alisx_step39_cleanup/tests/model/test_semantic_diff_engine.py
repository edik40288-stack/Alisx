from __future__ import annotations

from alisx.model.semantic_diff_engine import semantic_diff


def test_semantic_diff_extracts_ui_and_capability_signals():
    before = '<button disabled>Withdraw</button>'
    after = '''
    <form action="/api/withdraw" method="post"><input type="hidden" name="walletId" value="wallet_123"></form>
    <button>Withdraw</button><script>fetch('/graphql')</script><div>owner_id="victim_uuid" feature_flag='wallet_beta'</div>
    '''
    diff = semantic_diff(before, after, expected_owner_markers=['attacker_uuid'], foreign_owner_markers=['victim_uuid'])
    assert diff['forms'][0]['action'] == '/api/withdraw'
    assert diff['hidden_inputs'][0]['name'] == 'walletId'
    assert any(item['label'] == 'Withdraw' and item['after_disabled'] is False for item in diff['disabled_enabled_states'])
    assert '/graphql' in diff['api_endpoint_references']
    assert 'start_withdraw' in diff['new_capability_visible']
    assert diff['foreign_owner_marker_visible'] is True
    assert diff['state_transition_available'] is True


def test_semantic_diff_marks_only_nonce_diff():
    assert semantic_diff('<input name="csrf" value="a">', '<input name="csrf" value="b">')['only_nonce_diff'] is True
