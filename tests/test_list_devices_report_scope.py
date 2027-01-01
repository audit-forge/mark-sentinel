import pytest

from storage import AgentStore


REPORT_FIELDS = ('scan_date', 'profile', 'mode', 'target', 'fail_count',
                 'warn_count', 'pass_count', 'report_time')


@pytest.fixture
def store(tmp_path, monkeypatch):
    monkeypatch.setattr('storage.time.time', lambda: 1800000000)
    return AgentStore(tmp_path / 'scope.db')


def report(prefix, fail):
    return {'scan_date': prefix + '-date', 'profile': prefix + '-profile',
            'mode': prefix + '-mode', 'target': prefix + '-target',
            'summary': {'fail': fail, 'warn': 2, 'pass': 3}}


def test_list_and_rollup_do_not_expose_reports_across_moves_or_aba(store):
    store.upsert_report('device', 'host', report('old-a', 17), client_org_id='a')
    initial, = store.list_devices('a')
    assert initial['target'] == 'old-a-target'
    assert store.rollup_by_client_org()['a']['critical'] == 1

    for org in ('b', 'a'):
        assert store.set_device_client_org('device', org)
        for scope in (org, None):
            device, = store.list_devices(scope)
            assert all(device[field] is None for field in REPORT_FIELDS)
        bucket = store.rollup_by_client_org()[org]
        assert (bucket['device_count'], bucket['no_data'], bucket['critical'],
                bucket['last_scan_at'], bucket['worst_severity']) == (1, 1, 0, 0, 'no_data')

    store.upsert_report('device', 'host', report('new-a', 0))
    device, = store.list_devices('a')
    assert tuple(device[field] for field in REPORT_FIELDS) == (
        'new-a-date', 'new-a-profile', 'new-a-mode', 'new-a-target', 0, 2, 3, 1800000000)
    bucket = store.rollup_by_client_org()['a']
    assert (bucket['device_count'], bucket['warning'], bucket['no_data']) == (1, 1, 0)


@pytest.mark.parametrize('column,value', [
    ('scope_bound', None), ('scope_bound', 0), ('client_org_id', 'other'),
    ('risk_scope_generation', None), ('risk_scope_generation', 99),
    ('risk_scope_generation', 'invalid'),
])
def test_latest_report_must_match_exact_scope_and_never_falls_back(store, column, value):
    store.upsert_report('device', 'host', report('older', 1), client_org_id='a')
    store.upsert_report('device', 'host', report('latest', 2), client_org_id='a')
    with store._conn() as conn:
        conn.execute(f'UPDATE reports SET {column}=? WHERE id=(SELECT MAX(id) FROM reports)', (value,))
    device, = store.list_devices('a')
    assert all(device[field] is None for field in REPORT_FIELDS)
    assert store.rollup_by_client_org()['a']['no_data'] == 1


def test_unassigned_scope_matches_null_only_and_ties_choose_latest(store):
    store.upsert_report('device', 'host', report('first', 1))
    store.upsert_report('device', 'host', report('second', 2))
    device, = store.list_devices('')
    assert device['target'] == 'second-target'
    assert store.rollup_by_client_org()[None]['device_count'] == 1
    with store._conn() as conn:
        conn.execute("UPDATE reports SET client_org_id='' WHERE id=(SELECT MAX(id) FROM reports)")
    device, = store.list_devices('')
    assert all(device[field] is None for field in REPORT_FIELDS)
