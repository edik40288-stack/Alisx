from alisx.nexus.goal_directed_chain import build_goal_directed_chain_plans
from alisx.nexus.route_memory_replay import build_route_replay_plan


def _env(role, method, url, body=None, response=None, cid='c'):
    return {
        'role': role, 'method': method, 'url': url, 'target_host': 'lab.local',
        'auth_context_id': f'{role}_auth', 'headers': {'authorization': f'Bearer {role}'},
        'source_capture_id': cid, 'body': body or {}, 'response_body': response or {},
        'expected_behavior': {'check': 'baseline_access', 'deny_expected': False},
    }


def test_goal_chain_uses_intermediate_attacker_artifacts_in_terminal_request():
    envs = [
        _env('attacker','POST','https://lab.local/api/flow/prepare', {'deviceRef':'DEVATTACKER0000000001'}, {'challengeRef':'CHALATTACKER0000001'}, 'a1'),
        _env('attacker','POST','https://lab.local/api/beneficiaries/init', {'addressRef':'ADDRATTACKER0000001'}, {'beneficiaryRef':'BENATTACKER00000001'}, 'a2'),
        _env('victim','POST','https://lab.local/api/withdraw/quotes/prepare', {'walletRef':'WALVICTIM0000000001'}, {'quoteRef':'QUOTEVIC0000000001'}, 'v1'),
        _env('attacker','POST','https://lab.local/api/withdraw/quotes/QUOTEATTACKER0000001/finalize', {
            'challengeRef':'CHALOLDATTACKER0001', 'beneficiaryRef':'BENOLDATTACKER00001', 'deviceRef':'DEVOLDATTACKER000001'
        }, {'status':'ready'}, 'a3'),
    ]
    plans = build_goal_directed_chain_plans(envs)
    assert plans, 'planner must produce terminal chain replay plans'
    wire = str(plans[0]['replay_envelope'])
    assert 'QUOTEVIC0000000001' in wire
    assert 'CHALATTACKER0000001' in wire
    assert 'BENATTACKER00000001' in wire
    assert plans[0]['materialization']['chain_depth'] >= 3


def test_route_replay_plan_includes_goal_directed_chain_without_paired_hint():
    envs = [
        _env('attacker','POST','https://lab.local/api/flow/prepare', {'deviceRef':'DEVATTACKER0000000001'}, {'challengeRef':'CHALATTACKER0000001'}, 'a1'),
        _env('attacker','POST','https://lab.local/api/beneficiaries/init', {'addressRef':'ADDRATTACKER0000001'}, {'beneficiaryRef':'BENATTACKER00000001'}, 'a2'),
        _env('victim','POST','https://lab.local/api/withdraw/quotes/prepare', {'walletRef':'WALVICTIM0000000001'}, {'quoteRef':'QUOTEVIC0000000001'}, 'v1'),
        _env('attacker','POST','https://lab.local/api/withdraw/quotes/QUOTEATTACKER0000001/finalize', {
            'challengeRef':'CHALOLDATTACKER0001', 'beneficiaryRef':'BENOLDATTACKER00001', 'deviceRef':'DEVOLDATTACKER000001'
        }, {'status':'ready'}, 'a3'),
    ]
    report = build_route_replay_plan(envs)
    chain = [p for p in report['plans'] if (p.get('attack_recipe') or {}).get('strategy') == 'goal_directed_state_chain']
    assert chain
    wire = str(chain[0]['replay_envelope'])
    assert 'QUOTEVIC0000000001' in wire
    assert 'CHALATTACKER0000001' in wire
    assert 'BENATTACKER00000001' in wire


def test_micro_step_alone_is_not_confirmed_target():
    envs = [_env('attacker','POST','https://lab.local/api/flow/prepare', {'deviceRef':'DEVATTACKER0000000001'}, {'challengeRef':'CHALATTACKER0000001'}, 'a1')]
    assert build_goal_directed_chain_plans(envs) == []
