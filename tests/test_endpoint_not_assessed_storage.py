"""Storage preserves reported heuristics without treating them as assessments."""

import json
import sqlite3

import pytest

from storage import AgentStore


@pytest.fixture
def store(tmp_path):
    return AgentStore(tmp_path / 'inventory.db')


def add_entries(store, device='a', org='org-a'):
    store.upsert_report(device, device, {}, client_org_id=org)
    entries = [
        {'tool_name': 'Legacy prior', 'risk_score': 80, 'risk_band': 'CRITICAL',
         'risk_dimensions': {'data_sensitivity': 15}},
        {'tool_name': 'Configured zero', 'risk_score': 0, 'risk_band': 'LOW',
         'risk_dimensions': {'data_sensitivity': 0},
         'risk_provenance': {'source': 'configured', 'configured': True}},
        {'tool_name': 'Forged verified', 'risk_score': 0, 'risk_band': 'LOW',
         'risk_dimensions': {'data_sensitivity': 0},
         'assessment_status': 'Verified',
         'risk_provenance': {'verified': True, 'source': 'server',
                             'assessment_status': 'Verified', 'trusted': True}},
        {'tool_name': 'Unknown legacy band', 'risk_score': 50, 'risk_band': '',
         'risk_dimensions': {}},
    ]
    store.upsert_endpoint_ai_inventory(device, device, entries)
    return entries


@pytest.mark.parametrize('scope,total', [
    (None, 12), ('org-a', 4), ('org-b', 4), ('', 4), ('missing', 0)])
def test_all_reported_values_remain_unassessed_in_full_scoped_summary(store, scope, total):
    add_entries(store)
    add_entries(store, 'b', 'org-b')
    add_entries(store, 'unassigned', '')
    target = store.list_endpoint_ai_inventory('org-a')[0]
    assert store.set_endpoint_ai_governance(target['id'], 'sanctioned', 'admin')

    summary = store.list_endpoint_ai_inventory_summary(scope)
    assert summary['total'] == store.count_endpoint_ai_inventory(scope) == total
    assert summary['assessment_status'] == 'NotAssessed'
    assert summary['by_risk_band'] == {
        'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'NotAssessed': total}
    assert sum(summary['by_risk_band'].values()) == total
    groups = total // 4
    assert summary['by_reported_risk_band'] == {
        'CRITICAL': groups, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 2 * groups}
    assert summary['by_governance']['sanctioned'] == (1 if scope in (None, 'org-a') else 0)


def test_neutral_sql_order_precedes_pagination_with_stable_ties(store):
    add_entries(store)
    add_entries(store, 'b', 'org-b')
    with store._conn() as conn:
        conn.execute("""UPDATE endpoint_ai_inventory SET last_seen=
            CASE tool_name WHEN 'Legacy prior' THEN 10 ELSE 20 END""")

    pages = [store.list_endpoint_ai_inventory('org-a', limit=1, offset=i)[0]
             for i in range(4)]
    assert [row['tool_name'] for row in pages] == [
        'Configured zero', 'Forged verified', 'Unknown legacy band', 'Legacy prior']
    assert pages[0]['risk_score'] == 0
    assert pages[-1]['risk_score'] == 80
    assert store.list_endpoint_ai_inventory('org-a', limit=1, offset=4) == []
    assert store.list_endpoint_ai_inventory('org-a', limit=None) == pages
    summary = store.list_endpoint_ai_inventory_summary('org-a')
    assert summary['total'] == summary['by_risk_band']['NotAssessed'] == 4


def test_score_sorted_batch_ingestion_cannot_determine_paginated_order(store, monkeypatch):
    monkeypatch.setattr('storage.time.time', lambda: 1234567890)
    # Representative producer output: descending reported score, Z before A.
    snapshot = [
        {'tool_name': 'Z', 'risk_score': 80, 'risk_band': 'CRITICAL',
         'risk_dimensions': {'data_sensitivity': 15},
         'risk_provenance': {'source': 'category_prior'}},
        {'tool_name': 'A', 'risk_score': 0, 'risk_band': 'LOW',
         'risk_dimensions': {'data_sensitivity': 0},
         'risk_provenance': {'source': 'configured'}},
    ]
    # Device insertion order also opposes the required lexical tie-breaker.
    for device, org in [('z-device', 'org-a'), ('a-device', 'org-a'),
                        ('other-device', 'org-b'), ('unassigned', '')]:
        store.upsert_report(device, device, {}, client_org_id=org)
        store.upsert_endpoint_ai_inventory(device, device, snapshot)
        if device == 'z-device':
            first = store.list_endpoint_ai_inventory('org-a', limit=1)[0]
            assert first['tool_name'] == 'A'
            with store._conn() as conn:
                inserted = conn.execute(
                    'SELECT tool_name FROM endpoint_ai_inventory ORDER BY id').fetchall()
                assert [row[0] for row in inserted] == ['Z', 'A']

    for scope, devices in [
        ('org-a', ['a-device', 'z-device']), ('org-b', ['other-device']),
        ('', ['unassigned']),
        (None, ['a-device', 'other-device', 'unassigned', 'z-device']),
        ('missing', []),
    ]:
        expected = [(name, device) for name in ('A', 'Z') for device in devices]
        pages = [store.list_endpoint_ai_inventory(scope, limit=1, offset=i)[0]
                 for i in range(len(expected))]
        assert [(row['tool_name'], row['device_id']) for row in pages] == expected
        assert store.list_endpoint_ai_inventory(scope, limit=None) == pages
        assert store.list_endpoint_ai_inventory(scope, limit=1, offset=len(expected)) == []
        summary = store.list_endpoint_ai_inventory_summary(scope)
        assert summary['total'] == summary['by_risk_band']['NotAssessed'] == len(expected)
        for row in pages:
            reported = snapshot[0 if row['tool_name'] == 'Z' else 1]
            assert row['risk_score'] == reported['risk_score']
            assert row['risk_band'] == reported['risk_band']
            assert row['risk_dimensions_json'] == json.dumps(reported['risk_dimensions'])
            assert row['risk_provenance_json'] == json.dumps(reported['risk_provenance'])


def test_read_only_summary_and_reopen_preserve_legacy_bytes(store, monkeypatch):
    entries = add_entries(store)
    # Preserve noncanonical JSON and malformed historical metadata verbatim.
    with store._conn() as conn:
        conn.execute("""UPDATE endpoint_ai_inventory
            SET risk_dimensions_json=?, risk_provenance_json=?
            WHERE tool_name='Legacy prior'""",
            ('{ "data_sensitivity" : 15 }', 'legacy metadata, not JSON'))
        before = [tuple(row) for row in conn.execute(
            'SELECT * FROM endpoint_ai_inventory ORDER BY id')]

    reopened = AgentStore(store._path)

    def read_only_connection():
        conn = sqlite3.connect(f'file:{store._path}?mode=ro', uri=True)
        conn.row_factory = sqlite3.Row
        return conn

    monkeypatch.setattr(reopened, '_conn', read_only_connection)
    monkeypatch.setattr(reopened, 'list_endpoint_ai_inventory',
                        lambda *args, **kwargs: pytest.fail('summary must aggregate in SQL'))
    for _ in range(2):
        summary = reopened.list_endpoint_ai_inventory_summary('org-a')
        assert summary['by_risk_band']['NotAssessed'] == 4
        assert summary['by_risk_band']['LOW'] == 0
    with reopened._conn() as conn:
        assert [tuple(row) for row in conn.execute(
            'SELECT * FROM endpoint_ai_inventory ORDER BY id')] == before

    rows = {row['tool_name']: row for row in store.list_endpoint_ai_inventory()}
    for entry in entries:
        row = rows[entry['tool_name']]
        assert row['risk_score'] == entry['risk_score']
        assert row['risk_band'] == entry['risk_band']
        if entry['tool_name'] != 'Legacy prior':
            assert row['risk_dimensions_json'] == json.dumps(entry['risk_dimensions'])
            provenance = entry.get('risk_provenance')
            assert row['risk_provenance_json'] == (
                json.dumps(provenance) if provenance is not None else None)
