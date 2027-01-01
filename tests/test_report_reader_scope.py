import pytest

from storage import AgentStore


@pytest.fixture
def store(tmp_path, monkeypatch):
    monkeypatch.setattr('storage.time.time', lambda: 1800000000)
    return AgentStore(tmp_path / 'reports.db')


def report(label, profile='fedramp'):
    return {'scan_date': label + '-date', 'profile': profile, 'mode': label + '-mode',
            'target': label + '-target', 'marker': label + '-secret',
            'summary': {'fail': 7, 'warn': 8, 'pass': 9},
            'findings': [{'check_id': label, 'title': label + '-title',
                          'severity': 'HIGH', 'status': 'FAIL'}]}


def assert_no_reports(store, scope):
    assert store.list_devices_by_profile(['fedramp'], client_org_id=scope) == []
    assert store.get_latest_report('d', scope) is None
    assert store.get_previous_report('d', scope) is None
    assert store.get_device_timeseries('d', scope) == []
    assert store.get_all_latest_reports(scope) == []
    assert store.get_active_critical_high_findings(scope) == []


@pytest.mark.parametrize('initial,moved', [('a', 'b'), (None, 'a')])
def test_reports_do_not_cross_moves_or_aba_and_new_epoch_works(store, initial, moved):
    store.upsert_report('d', 'host', report('old'), client_org_id=initial or '')
    original_scope = initial or ''
    assert store.get_latest_report('d', original_scope)['marker'] == 'old-secret'
    assert store.list_devices_by_profile(['fedramp'], original_scope)[0]['_report']['marker'] == 'old-secret'
    assert store.set_device_client_org('d', moved)
    assert_no_reports(store, moved)
    assert_no_reports(store, None)
    assert store.set_device_client_org('d', initial)
    assert_no_reports(store, original_scope)
    assert_no_reports(store, None)

    store.upsert_report('d', 'host', report('new'))
    assert store.get_latest_report('d', original_scope)['marker'] == 'new-secret'
    assert store.get_previous_report('d', original_scope) is None
    assert store.list_devices_by_profile(['fedramp'], original_scope)[0]['_report']['marker'] == 'new-secret'
    assert store.get_all_latest_reports(original_scope)[0]['marker'] == 'new-secret'
    assert [item['check_id'] for item in store.get_active_critical_high_findings(original_scope)] == ['new']
    assert len(store.get_device_timeseries('d', original_scope)) == 1
    assert_no_reports(store, 'other')
    store.upsert_report('d', 'host', report('newer'))
    assert store.get_previous_report('d', original_scope)['marker'] == 'new-secret'
    assert len(store.get_device_timeseries('d', original_scope)) == 2


@pytest.mark.parametrize('column,value', [('scope_bound', None), ('client_org_id', 'b'),
                                          ('risk_scope_generation', None),
                                          ('risk_scope_generation', 'bad')])
def test_invalid_latest_never_falls_back_and_previous_is_exact(store, column, value):
    store.upsert_report('d', 'host', report('first'), client_org_id='a')
    store.upsert_report('d', 'host', report('second'), client_org_id='a')
    store.upsert_report('d', 'host', report('third'), client_org_id='a')
    with store._conn() as conn:
        conn.execute(f'UPDATE reports SET {column}=? WHERE id IN (2, 3)', (value,))
    assert store.get_latest_report('d', 'a') is None
    assert store.get_previous_report('d', 'a') is None
    assert store.list_devices_by_profile(['fedramp'], 'a') == []
    assert store.get_all_latest_reports('a') == []
    assert store.get_active_critical_high_findings('a') == []
    assert len(store.get_device_timeseries('d', 'a')) == 1


def test_profile_selection_is_latest_matching_not_latest_overall(store):
    store.upsert_report('d', 'host', report('matching'), client_org_id='a')
    store.upsert_report('d', 'host', report('different', 'other'))
    assert store.list_devices_by_profile(['fedramp'], 'a')[0]['_report']['marker'] == 'matching-secret'
    assert store.get_latest_report('d', 'a')['marker'] == 'different-secret'
    assert store.list_devices_by_profile([], 'a') == []


def test_scoped_findings_do_not_use_or_clear_global_overrides(store):
    store.upsert_risk_override('old', 'resolved', '', '', None, 'admin')
    store.upsert_report('d', 'host', report('old'), client_org_id='a')
    assert [item['check_id'] for item in store.get_active_critical_high_findings('a')] == ['old']
    assert store.get_risk_overrides()[0]['action'] == 'resolved'


def test_fleet_queries_filter_org_and_stale_reports_cannot_clear_overrides(store, monkeypatch):
    store.upsert_report('d', 'host', report('stale'), client_org_id='a')
    store.upsert_report('b', 'host-b', report('other'), client_org_id='b')
    store.upsert_report('u', 'host-u', report('unassigned'))
    store.upsert_risk_override('stale', 'resolved', '', '', None, 'admin')
    monkeypatch.setattr('storage.time.time', lambda: 1800000001)
    store.upsert_report('d', 'host', report('stale'))
    store.set_device_client_org('d', 'b')
    store.set_device_client_org('d', 'a')
    assert store.get_all_latest_reports('a') == []
    assert [r['marker'] for r in store.get_all_latest_reports('b')] == ['other-secret']
    assert [r['marker'] for r in store.get_all_latest_reports('')] == ['unassigned-secret']
    assert {r['marker'] for r in store.get_all_latest_reports()} == {'other-secret', 'unassigned-secret'}
    assert store.get_active_critical_high_findings('a') == []
    assert {f['check_id'] for f in store.get_active_critical_high_findings()} == {'other', 'unassigned'}
    assert store.get_risk_overrides()[0]['action'] == 'resolved'


def test_new_different_profile_does_not_revive_old_matching_profile(store):
    store.upsert_report('d', 'host', report('old'), client_org_id='a')
    store.set_device_client_org('d', 'b')
    store.upsert_report('d', 'host', report('b-report'))
    store.set_device_client_org('d', 'a')
    store.upsert_report('d', 'host', report('current', 'other'))
    assert store.list_devices_by_profile(['fedramp'], 'a') == []
    assert store.get_latest_report('d', 'a')['marker'] == 'current-secret'
