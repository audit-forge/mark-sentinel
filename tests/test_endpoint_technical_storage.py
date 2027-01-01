"""Atomic snapshots and current scoped assessments using the real finding engine."""

import json
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from storage import AgentStore
from connectors import endpoint_technical_assessment
from connectors.endpoint_ai_risk import project_endpoint_ai_risk


@pytest.fixture
def store(tmp_path, monkeypatch):
    monkeypatch.setattr('storage.time.time', lambda: 2000)
    return AgentStore(tmp_path / 'technical.db')


def entry(observed_at=2000, adverse=True, name='Tool'):
    return {'tool_name': name, 'risk_score': 83, 'risk_band': 'CRITICAL',
            'risk_dimensions': {'legacy': 9}, 'risk_provenance': {'source': 'reported'},
            'running': True, 'technical_evidence': {
                'schema_version': 'endpoint_technical_observation_v1',
                'observed_at': observed_at,
                'listener_binding': {
                    'collection_status': 'observed',
                    'attribution': 'exact_process_current_user',
                    'processes': [{'pid': 123, 'started_at': observed_at - 100}],
                    'binding_scopes': ['wildcard' if adverse else 'loopback'],
                    'complete': True},
                'credential_permissions': {
                    'collection_status': 'observed', 'files_checked': 1,
                    'owner_only': True, 'other_readable': False,
                    'acl_evaluated': True, 'context_matches': True},
                'command_approval': {
                    'collection_status': 'observed', 'policy': 'approval_required',
                    'configuration_scope': 'user_known_locations', 'complete': True}}}


def ingest(store, entries=None, device='dev', org='org-a'):
    store.upsert_report(device, device, {}, client_org_id=org)
    return store.upsert_endpoint_ai_inventory(
        device, device, [entry()] if entries is None else entries, record_snapshot=True)


def current(store, **kwargs):
    return next(iter(store.get_endpoint_technical_assessments(**kwargs).values()))


def reference_for(store, inventory_id):
    with store._conn() as conn:
        return dict(conn.execute("""SELECT a.snapshot_id, a.id AS assessment_id, s.received_at
            FROM endpoint_ai_technical_assessments a JOIN endpoint_ai_snapshots s ON s.id=a.snapshot_id
            WHERE a.inventory_id=? ORDER BY a.id DESC LIMIT 1""", (inventory_id,)).fetchone())


def database_rows(store):
    with store._conn() as conn:
        return {table: [tuple(row) for row in conn.execute(f'SELECT * FROM {table} ORDER BY id')]
                for table in ('endpoint_ai_inventory', 'endpoint_ai_snapshots',
                              'endpoint_ai_technical_assessments', 'inventory_receipts')}


def test_atomic_snapshot_membership_receipt_and_same_second_ids(store):
    first = ingest(store)
    second = ingest(store, [entry(adverse=False)])
    assert second > first
    assert current(store)['status'] == 'NoFindingsObserved'
    with store._conn() as conn:
        snapshots = conn.execute('SELECT * FROM endpoint_ai_snapshots ORDER BY id').fetchall()
        assert [r['received_at'] for r in snapshots] == [2000, 2000]
        assert snapshots[0]['payload_digest'] != snapshots[1]['payload_digest']
        row = conn.execute('SELECT * FROM endpoint_ai_inventory').fetchone()
        assert row['last_snapshot_id'] == second
        assert row['present_in_snapshot'] == 1
        assert conn.execute('SELECT COUNT(*) FROM endpoint_ai_technical_assessments').fetchone()[0] == 2
    assert len(store.list_inventory_receipts('dev')) == 2
    assert store.list_endpoint_ai_inventory_summary()['by_risk_band']['NotAssessed'] == 1


@pytest.mark.parametrize('name', ["X') OR 1=1 --", "X'); DROP TABLE endpoint_ai_snapshots; --"])
def test_technical_snapshot_tool_names_remain_bound_values(store, name):
    ingest(store, [entry(name='Other')], device='other', org='org-b')
    other_rows = store.list_endpoint_ai_inventory(client_org_id='org-b')
    other_assessments = store.get_endpoint_technical_assessments(client_org_id='org-b')
    ingest(store, [entry(name=name)])
    rows = store.list_endpoint_ai_inventory(client_org_id='org-a')
    assert [row['tool_name'] for row in rows] == [name]
    assert store.get_endpoint_technical_assessments(client_org_id='org-a')[rows[0]['id']]['score'] == 40
    assert store.list_endpoint_ai_inventory(client_org_id='org-b') == other_rows
    assert store.get_endpoint_technical_assessments(client_org_id='org-b') == other_assessments
    with store._conn() as conn:
        assert conn.execute('SELECT COUNT(*) FROM endpoint_ai_snapshots').fetchone()[0] == 2


@pytest.mark.parametrize('fault', ['inventory_receipts', 'endpoint_ai_technical_assessments'])
def test_ingest_failure_rolls_back_every_write(store, fault):
    ingest(store)
    before = database_rows(store)
    with store._conn() as conn:
        conn.execute(f"""CREATE TRIGGER fail_ingest BEFORE INSERT ON {fault}
            BEGIN SELECT RAISE(ABORT, 'injected failure'); END""")
    with pytest.raises(sqlite3.IntegrityError, match='injected failure'):
        store.upsert_endpoint_ai_inventory('dev', 'changed', [entry(adverse=False), entry(name='New')],
                                           record_snapshot=True)
    assert database_rows(store) == before


def test_invalid_evidence_rolls_back_snapshot_and_raw_inventory(store):
    ingest(store)
    before = database_rows(store)
    forged = entry()
    forged['technical_evidence']['score'] = 0
    with pytest.raises(ValueError):
        store.upsert_endpoint_ai_inventory('dev', 'host', [forged], record_snapshot=True)
    assert database_rows(store) == before


@pytest.mark.parametrize('entries', [[], [dict(tool_name='Other', risk_score=0)]])
def test_missing_tools_are_not_current_and_empty_snapshot_has_receipt(store, entries):
    first = ingest(store)
    with store._conn() as conn:
        original = tuple(conn.execute('SELECT * FROM endpoint_ai_technical_assessments').fetchone())
    snapshot = ingest(store, entries)
    with store._conn() as conn:
        row = conn.execute("SELECT * FROM endpoint_ai_inventory WHERE tool_name='Tool'").fetchone()
        assert (row['running'], row['present_in_snapshot'], row['last_snapshot_id']) == (0, 0, snapshot)
        revisions = conn.execute('SELECT * FROM endpoint_ai_technical_assessments WHERE inventory_id=?',
                                 (row['id'],)).fetchall()
        assert [tuple(revision) for revision in revisions] == [original]
        assert revisions[0]['snapshot_id'] == first
    result = store.get_endpoint_technical_assessments(inventory_ids=[row['id']])[row['id']]
    assert result['status'] == 'NotAssessed'
    assert result['reason'] == 'not_in_snapshot'
    assert result['score'] is None
    assert result['observed_at'] is None
    assert result['coverage']['evaluated'] == 0
    assert store.list_inventory_receipts('dev')[0]['empty_snapshot'] == int(not entries)


@pytest.mark.parametrize('canonical', [False, True])
def test_legacy_updates_clear_current_claim_without_automatic_legacy_receipts(store, canonical):
    ingest(store)
    legacy = entry()
    del legacy['technical_evidence']
    result = store.upsert_endpoint_ai_inventory('dev', 'host', [legacy], record_snapshot=canonical)
    assert (result is not None) == canonical
    assert current(store)['status'] == 'NotAssessed'
    assert current(store)['score'] is None
    assert len(store.list_inventory_receipts('dev')) == 1 + canonical
    if not canonical:
        store.record_inventory_receipt('dev', 1)
        assert len(store.list_inventory_receipts('dev')) == 2
        with store._conn() as conn:
            assert conn.execute('SELECT last_snapshot_id FROM endpoint_ai_inventory').fetchone()[0] is None


def test_replay_cannot_extend_expiry(store, monkeypatch):
    ingest(store)
    assert current(store, now=2899)['score'] == 40
    monkeypatch.setattr('storage.time.time', lambda: 2899)
    ingest(store)
    assert current(store, now=2899)['expires_at'] == 2900
    assert current(store, now=2900)['status'] == 'Stale'
    assert current(store, now=2900)['score'] is None
    monkeypatch.setattr('storage.time.time', lambda: 3000)
    ingest(store)
    assert current(store)['status'] == 'Stale'
    assert current(store)['score'] is None


def test_tolerated_future_clock_replay_keeps_original_expiry(store, monkeypatch):
    ingest(store, [entry(2060)])
    assert current(store)['expires_at'] == 2900
    monkeypatch.setattr('storage.time.time', lambda: 2060)
    ingest(store, [entry(2060)])
    assert current(store)['expires_at'] == 2900
    assert current(store, now=2900)['score'] is None


def test_newer_unknown_observation_also_blocks_older_findings(store):
    unknown = entry()
    unknown['technical_evidence']['listener_binding'] = {
        'collection_status': 'not_observed', 'attribution': 'unknown',
        'processes': [], 'binding_scopes': [], 'complete': False}
    unknown['technical_evidence']['credential_permissions'] = {
        'collection_status': 'not_observed', 'files_checked': 0,
        'owner_only': None, 'other_readable': None, 'acl_evaluated': False,
        'context_matches': False}
    unknown['technical_evidence']['command_approval'] = {
        'collection_status': 'not_observed', 'policy': 'unknown',
        'configuration_scope': 'unknown', 'complete': False}
    ingest(store, [unknown])
    assert current(store)['status'] == 'NotAssessed'
    ingest(store, [entry(1999)])
    assert current(store)['reason'] == 'observation_out_of_order'


@pytest.mark.parametrize('new_adverse,old_adverse', [(False, True), (True, False)])
def test_out_of_order_observation_does_not_replace_newer_facts(store, new_adverse, old_adverse):
    ingest(store, [entry(2000, new_adverse)])
    later_snapshot = ingest(store, [entry(1999, old_adverse)])
    result = current(store)
    assert result['status'] == 'NotAssessed'
    assert result['reason'] == 'observation_out_of_order'
    assert result['score'] is None
    with store._conn() as conn:
        row = conn.execute('SELECT * FROM endpoint_ai_inventory').fetchone()
        assert row['last_snapshot_id'] == later_snapshot
        assert row['technical_observed_at'] == 2000


def test_high_water_mark_survives_missing_snapshot_and_pruning(store):
    ingest(store)
    for _ in range(101):
        store.upsert_endpoint_ai_inventory('dev', 'host', [], record_snapshot=True)
    with store._conn() as conn:
        assert conn.execute('SELECT COUNT(*) FROM endpoint_ai_technical_assessments').fetchone()[0] == 0
    assert current(store)['reason'] == 'not_in_snapshot'
    ingest(store, [entry(1999)])
    assert current(store)['reason'] == 'observation_out_of_order'


@pytest.mark.parametrize('assignment', ['manual', 'report', 'direct_sql'])
def test_org_changes_invalidate_visibility_even_after_return_to_original_org(store, assignment):
    ingest(store)
    if assignment == 'manual':
        store.set_device_client_org('dev', 'org-b')
    elif assignment == 'report':
        store.upsert_report('dev', 'host', {}, client_org_id='org-b')
    else:
        with store._conn() as conn:
            conn.execute("UPDATE devices SET client_org_id='org-b' WHERE device_id='dev'")
    assert store.get_endpoint_technical_assessments(client_org_id='org-a') == {}
    result = current(store, client_org_id='org-b')
    assert result['score'] is None
    assert result['observed_at'] is None
    store.set_device_client_org('dev', 'org-a')
    assert current(store)['status'] == 'NotAssessed'
    ingest(store, [entry(adverse=False)])
    assert current(store)['score'] == 0


def test_scope_is_derived_only_from_device_and_id_filter_cannot_widen_it(store):
    for device, org in [('a', 'org-a'), ('b', 'org-b'), ('u', '')]:
        forged = entry()
        forged.update(client_org_id='org-a', technical_assessment={'score': 0})
        ingest(store, [forged], device, org)
    all_rows = store.get_endpoint_technical_assessments()
    assert len(all_rows) == 3
    for scope in ('org-a', 'org-b', ''):
        result = store.get_endpoint_technical_assessments(client_org_id=scope,
                                                         inventory_ids=list(all_rows))
        assert len(result) == 1
        assert next(iter(result.values()))['score'] == 40
    assert store.get_endpoint_technical_assessments(client_org_id='missing') == {}
    assert store.get_endpoint_technical_assessments(inventory_ids=[True, '1', -1, 2**64, 999999]) == {}
    assert store.get_endpoint_technical_assessments(inventory_ids=[]) == {}


def test_agent_registry_is_scoped_to_current_device_organization(store):
    ingest(store, device='a', org='org-a')
    ingest(store, device='b', org='org-b')
    a_rows = store.list_agent_identity_registry('org-a')
    b_rows = store.list_agent_identity_registry('org-b')
    assert len(a_rows) == len(b_rows) == 1
    assert a_rows[0]['device_id'] == 'a'
    assert b_rows[0]['device_id'] == 'b'
    assert not store.update_agent_identity_registry(
        b_rows[0]['id'], owner='attacker', purpose='', approval_status='approved',
        changed_by='attacker', client_org_id='org-a')
    store.set_device_client_org('a', 'org-b')
    assert store.list_agent_identity_registry('org-a') == []


def test_registry_review_date_lifecycle_and_atomicity(store):
    ingest(store, device='a', org='org-a')
    row = store.list_agent_identity_registry('org-a')[0]
    kwargs = dict(owner='', purpose='', approval_status='unapproved', changed_by='admin', client_org_id='org-a')
    assert row['next_review_due_date'] is None
    assert store.update_agent_identity_registry(row['id'], **kwargs, next_review_due_date='2028-02-29', expected_revision=row['observation_revision'])
    assert not store.update_agent_identity_registry(row['id'], **kwargs, next_review_due_date=None, expected_revision=row['observation_revision'])
    assert not store.update_agent_identity_registry(row['id'], **{**kwargs, 'client_org_id': 'org-b'}, next_review_due_date=None)
    assert store.update_agent_identity_registry(row['id'], **kwargs)
    assert store.list_agent_identity_registry('org-a')[0]['next_review_due_date'] == '2028-02-29'
    with store._conn() as conn:
        conn.execute("CREATE TRIGGER fail_review_audit BEFORE INSERT ON agent_identity_registry_audit WHEN NEW.field_name='next_review_due_date' BEGIN SELECT RAISE(ABORT, 'fail'); END")
    with pytest.raises(Exception):
        store.update_agent_identity_registry(row['id'], **kwargs, next_review_due_date=None)
    assert store.list_agent_identity_registry('org-a')[0]['next_review_due_date'] == '2028-02-29'
    with store._conn() as conn:
        conn.execute('DROP TRIGGER fail_review_audit')
    assert store.update_agent_identity_registry(row['id'], **kwargs, next_review_due_date=None)
    assert store.update_agent_identity_registry(row['id'], **kwargs, next_review_due_date='2030-01-02')
    store.set_device_client_org('a', 'org-b')
    events = [e for e in store.list_agent_registry_audit('org-a') if e['field_name'] == 'next_review_due_date']
    assert [(e['old_value'], e['new_value'], e['changed_by']) for e in events] == [
        ('2030-01-02', '', 'system:device-reassignment'), ('', '2030-01-02', 'admin'),
        ('2028-02-29', '', 'admin'), ('', '2028-02-29', 'admin')]
    with store._conn() as conn:
        assert conn.execute('SELECT next_review_due_date FROM agent_identity_registry WHERE id=?', (row['id'],)).fetchone()[0] is None


def test_registry_review_date_migration_and_reassignment_rollback(store):
    ingest(store, device='a', org='org-a')
    with store._conn() as conn:
        conn.execute('DROP TRIGGER reset_agent_registry_on_org_change')
        conn.execute('DROP TRIGGER clear_agent_registry_review_date_on_org_change')
        conn.execute('ALTER TABLE agent_identity_registry DROP COLUMN next_review_due_date')
    upgraded = AgentStore(store._path)
    row = upgraded.list_agent_identity_registry('org-a')[0]
    assert row['next_review_due_date'] is None
    assert upgraded.update_agent_identity_registry(row['id'], owner='', purpose='', approval_status='unapproved',
                                                   changed_by='admin', next_review_due_date='2030-01-02')
    reopened = AgentStore(store._path)
    assert reopened.list_agent_identity_registry('org-a')[0]['next_review_due_date'] == '2030-01-02'
    with reopened._conn() as conn:
        conn.execute("CREATE TRIGGER fail_reassignment_date BEFORE INSERT ON agent_identity_registry_audit WHEN NEW.field_name='next_review_due_date' AND NEW.changed_by='system:device-reassignment' BEGIN SELECT RAISE(ABORT, 'fail'); END")
    with pytest.raises(Exception):
        reopened.set_device_client_org('a', 'org-b')
    assert reopened.list_agent_identity_registry('org-a')[0]['next_review_due_date'] == '2030-01-02'
    assert reopened.list_agent_identity_registry('org-b') == []


def test_registry_review_date_migration_never_exposes_trigger_on_old_schema(store, monkeypatch):
    ingest(store, device='a', org='org-a')
    with store._conn() as conn:
        conn.execute('DROP TRIGGER clear_agent_registry_review_date_on_org_change')
        conn.execute('ALTER TABLE agent_identity_registry DROP COLUMN next_review_due_date')

    snapshots = []
    original_conn = AgentStore._conn

    def traced_conn(self):
        conn = original_conn(self)

        def trace(sql):
            if (sql.startswith('ALTER TABLE agent_identity_registry ADD COLUMN next_review_due_date')
                    or sql.startswith('CREATE TRIGGER IF NOT EXISTS clear_agent_registry_review_date_on_org_change')):
                with sqlite3.connect(str(store._path)) as observer:
                    columns = {row[1] for row in observer.execute('PRAGMA table_info(agent_identity_registry)')}
                    trigger = observer.execute("SELECT 1 FROM sqlite_master WHERE type='trigger' AND name='clear_agent_registry_review_date_on_org_change'").fetchone()
                    snapshots.append(('next_review_due_date' in columns, trigger is not None))

        conn.set_trace_callback(trace)
        return conn

    monkeypatch.setattr(AgentStore, '_conn', traced_conn)
    AgentStore(store._path)
    assert snapshots == [(False, False), (False, False)]
    with original_conn(store) as conn:
        assert 'next_review_due_date' in {row[1] for row in conn.execute('PRAGMA table_info(agent_identity_registry)')}
        assert conn.execute("SELECT 1 FROM sqlite_master WHERE type='trigger' AND name='clear_agent_registry_review_date_on_org_change'").fetchone()
    store.set_device_client_org('a', 'org-b')


def test_registry_review_date_survives_old_trigger_replacement(store):
    ingest(store, device='a', org='org-a')
    row = store.list_agent_identity_registry('org-a')[0]
    assert store.update_agent_identity_registry(row['id'], owner='owner', purpose='work',
                                               approval_status='approved', changed_by='admin',
                                               next_review_due_date='2030-01-02')
    with store._conn() as conn:
        conn.executescript("""
            DROP TRIGGER reset_agent_registry_on_org_change;
            CREATE TRIGGER reset_agent_registry_on_org_change
            AFTER UPDATE OF client_org_id ON devices
            WHEN COALESCE(OLD.client_org_id, '') != COALESCE(NEW.client_org_id, '')
            BEGIN
                UPDATE agent_identity_registry SET owner='', purpose='', approval_status='unapproved',
                    is_current=0, observation_revision=observation_revision+1 WHERE device_id=OLD.device_id;
            END;
        """)
        conn.execute("CREATE TRIGGER fail_date_audit BEFORE INSERT ON agent_identity_registry_audit WHEN NEW.field_name='next_review_due_date' AND NEW.changed_by='system:device-reassignment' BEGIN SELECT RAISE(ABORT, 'fail'); END")
    with pytest.raises(Exception):
        store.set_device_client_org('a', 'org-b')
    assert store.list_agent_identity_registry('org-a')[0]['next_review_due_date'] == '2030-01-02'
    with store._conn() as conn:
        conn.execute('DROP TRIGGER fail_date_audit')
    store.set_device_client_org('a', 'org-b')
    events = [e for e in store.list_agent_registry_audit('org-a') if e['field_name'] == 'next_review_due_date' and e['changed_by'] == 'system:device-reassignment']
    assert [(e['old_value'], e['new_value']) for e in events] == [('2030-01-02', '')]
    ingest(store, device='a', org='org-b')
    row = store.list_agent_identity_registry('org-b')[0]
    assert row['next_review_due_date'] is None
    store.set_device_client_org('a', 'org-a')
    ingest(store, device='a', org='org-a')
    assert store.list_agent_identity_registry('org-a')[0]['next_review_due_date'] is None


@pytest.mark.parametrize('value', ['2027-02-29', '2028-2-29', '2028-02-30', '0000-01-01', '', 1, True, [], '2028-01-01T00:00:00'])
def test_registry_review_date_validation(store, value):
    with pytest.raises(ValueError):
        store.update_agent_identity_registry(1, owner='', purpose='', approval_status='unapproved',
                                             changed_by='admin', next_review_due_date=value)


def test_registry_approval_does_not_survive_reassignment_or_device_deletion(store):
    ingest(store, device='a', org='org-a')
    row = store.list_agent_identity_registry('org-a')[0]
    assert store.update_agent_identity_registry(row['id'], owner='owner', purpose='work',
                                                approval_status='approved', changed_by='admin',
                                                client_org_id='org-a')
    store.set_device_client_org('a', 'org-b')
    store.set_device_client_org('a', 'org-a')
    assert store.list_agent_identity_registry('org-a') == []
    ingest(store, device='a', org='org-a')
    row = store.list_agent_identity_registry('org-a')[0]
    assert (row['owner'], row['purpose'], row['approval_status']) == ('', '', 'unapproved')
    store.delete_device('a')
    store.upsert_report('a', 'host', {}, client_org_id='org-a')
    assert store.list_agent_identity_registry('org-a') == []


def test_reassignment_audits_only_current_identities_on_moved_device(store):
    ingest(store, [entry(name='Current'), entry(name='Absent')], device='a', org='org-a')
    ingest(store, [entry(name='Current')], device='a', org='org-a')
    ingest(store, device='other', org='org-a')
    with store._conn() as conn:
        ids = {r['agent_name']: r['id'] for r in conn.execute('SELECT * FROM agent_identity_registry')}
    store.set_device_client_org('a', 'org-b')
    store.set_device_client_org('a', 'org-a')
    ingest(store, [entry(name='Current')], device='a', org='org-a')
    store.set_device_client_org('a', 'org-b')
    with store._conn() as conn:
        events = [tuple(row) for row in conn.execute('''SELECT registry_id, old_value, new_value, changed_by
            FROM agent_identity_registry_audit WHERE field_name='is_current' ORDER BY id''')]
    assert events == [(ids['Absent'], '1', '0', 'system:endpoint-change'),
                      (ids['Current'], '1', '0', 'system:device-reassignment'),
                      (ids['Current'], '0', '1', 'system:endpoint-change'),
                      (ids['Current'], '1', '0', 'system:device-reassignment')]
    assert store.list_agent_identity_registry('org-a')[0]['device_id'] == 'other'


def test_registry_marks_tools_absent_on_empty_canonical_snapshot(store):
    ingest(store, device='a', org='org-a')
    assert len(store.list_agent_identity_registry('org-a')) == 1
    ingest(store, [], device='a', org='org-a')
    assert store.list_agent_identity_registry('org-a') == []


def test_registry_retirement_audit_tracks_only_newly_absent_scoped_tools(store):
    ingest(store, [entry(name='Keep'), entry(name='Remove'), entry(name='Later')])
    ingest(store, [entry(name='Other device')], device='other', org='org-a')
    ingest(store, [entry(name='Other org')], device='foreign', org='org-b')
    with store._conn() as conn:
        ids = {row['agent_name']: row['id'] for row in conn.execute('SELECT * FROM agent_identity_registry')}
    # Legacy calls do not retire missing registry identities.
    store.upsert_endpoint_ai_inventory('dev', 'dev', [entry(name='Keep')])
    with store._conn() as conn:
        assert conn.execute('SELECT COUNT(*) FROM agent_identity_registry_audit').fetchone()[0] == 0
    ingest(store, [entry(name='Keep'), entry(name='Later')])
    ingest(store, [entry(name='Keep'), entry(name='Later')])
    ingest(store, [])
    ingest(store, [])
    with store._conn() as conn:
        events = [tuple(row) for row in conn.execute('''SELECT registry_id, field_name, old_value,
            new_value, changed_by, changed_at FROM agent_identity_registry_audit ORDER BY id''')]
        assert events == [(ids['Remove'], 'is_current', '1', '0', 'system:endpoint-change', 2000),
                          *[(identity, 'is_current', '1', '0', 'system:endpoint-change', 2000)
                            for identity in sorted([ids['Keep'], ids['Later']])]]
        assert {row['agent_name'] for row in conn.execute(
            'SELECT agent_name FROM agent_identity_registry WHERE is_current=1')} == {'Other device', 'Other org'}


@pytest.mark.parametrize('fault', ['agent_identity_registry_audit', 'inventory_receipts'])
def test_registry_retirement_and_audit_roll_back_on_failure(store, fault):
    ingest(store, [entry(name='Keep'), entry(name='Remove')])
    with store._conn() as conn:
        before = {table: [tuple(row) for row in conn.execute(f'SELECT * FROM {table} ORDER BY id')]
                  for table in ('agent_identity_registry', 'agent_identity_registry_audit')}
        conn.execute(f"""CREATE TRIGGER fail_retirement BEFORE INSERT ON {fault}
            BEGIN SELECT RAISE(ABORT, 'retirement failure'); END""")
    snapshot_before = database_rows(store)
    with pytest.raises(sqlite3.IntegrityError, match='retirement failure'):
        store.upsert_endpoint_ai_inventory('dev', 'dev', [entry(name='Keep')], record_snapshot=True)
    assert database_rows(store) == snapshot_before
    with store._conn() as conn:
        assert {table: [tuple(row) for row in conn.execute(f'SELECT * FROM {table} ORDER BY id')]
                for table in before} == before


@pytest.mark.parametrize('canonical', [False, True])
def test_registry_retire_reappear_retire_audit(store, canonical):
    ingest(store)
    ingest(store, [])
    store.upsert_endpoint_ai_inventory('dev', 'dev', [entry()], record_snapshot=canonical)
    # Repeated legacy entries and retained canonical entries are not reactivations.
    store.upsert_endpoint_ai_inventory('dev', 'dev', [entry(), *([] if canonical else [entry()])],
                                       record_snapshot=canonical)
    ingest(store, [])
    events = store.list_agent_registry_audit('org-a')
    assert [(e['old_value'], e['new_value']) for e in events] == [('1', '0'), ('0', '1'), ('1', '0')]
    assert all(e['field_name'] == 'is_current' and e['changed_by'] == 'system:endpoint-change'
               and e['changed_at'] == 2000 for e in events)


@pytest.mark.parametrize('canonical', [False, True])
@pytest.mark.parametrize('fault', ['audit', 'after_audit'])
def test_registry_reactivation_rolls_back_on_failure(store, canonical, fault):
    ingest(store)
    ingest(store, [])
    before = database_rows(store)
    with store._conn() as conn:
        registry_before = [tuple(row) for row in conn.execute('SELECT * FROM agent_identity_registry')]
        audit_before = [tuple(row) for row in conn.execute('SELECT * FROM agent_identity_registry_audit')]
        if fault == 'audit':
            conn.execute("""CREATE TRIGGER fail_reactivation BEFORE INSERT ON agent_identity_registry_audit
                WHEN NEW.field_name='is_current' AND NEW.new_value='1'
                BEGIN SELECT RAISE(ABORT, 'reactivation failure'); END""")
        else:
            conn.execute("""CREATE TRIGGER fail_reactivation AFTER INSERT ON agent_identity_registry_audit
                WHEN NEW.field_name='is_current' AND NEW.new_value='1'
                BEGIN SELECT RAISE(ABORT, 'reactivation failure'); END""")
    with pytest.raises(sqlite3.IntegrityError, match='reactivation failure'):
        store.upsert_endpoint_ai_inventory('dev', 'dev', [entry()], record_snapshot=canonical)
    assert database_rows(store) == before
    with store._conn() as conn:
        assert [tuple(row) for row in conn.execute('SELECT * FROM agent_identity_registry')] == registry_before
        assert [tuple(row) for row in conn.execute('SELECT * FROM agent_identity_registry_audit')] == audit_before


def test_inventory_timestamp_is_taken_after_transaction_begins(store, monkeypatch):
    ingest(store)
    statements = []
    original = store._conn

    def traced():
        conn = original()
        conn.set_trace_callback(statements.append)
        return conn

    def clock():
        assert 'BEGIN IMMEDIATE' in statements
        return 2001

    monkeypatch.setattr(store, '_conn', traced)
    monkeypatch.setattr('storage.time.time', clock)
    store.upsert_endpoint_ai_inventory('dev', 'dev', [], record_snapshot=True)
    with store._conn() as conn:
        assert conn.execute('SELECT changed_at FROM agent_identity_registry_audit').fetchone()[0] == 2001
        assert conn.execute('SELECT MAX(received_at) FROM endpoint_ai_snapshots').fetchone()[0] == 2001


def test_registry_audit_same_second_order_and_pagination_across_sources(store):
    ingest(store, device='archived')
    ingest(store, [], device='archived')
    ingest(store, device='archived')
    store.delete_device('archived')
    ingest(store, device='live')
    ingest(store, [], device='live')
    ingest(store, device='live')
    assert store.set_agent_registry_audit_hold('org-a', True, 'admin')
    assert store.set_agent_registry_audit_hold('org-a', False, 'admin')
    events = store.list_agent_registry_audit('org-a')
    # The persisted global event_seq orders same-second events chronologically:
    # hold events (allocated last) sort before the live reactivation, which
    # sorts before the archived events whose event_seq was preserved on copy.
    assert [(e['device_id'], e['field_name'], e['new_value'], e['archived']) for e in events] == [
        ('', 'legal_hold', 'released', 0), ('', 'legal_hold', 'enabled', 0),
        ('live', 'is_current', '1', 0), ('live', 'is_current', '0', 0),
        ('archived', 'is_current', '1', 1), ('archived', 'is_current', '0', 1)]
    assert [e['event_seq'] for e in events] == [6, 5, 4, 3, 2, 1]
    assert all(set(e) == {'client_org_id', 'device_id', 'identity_key', 'field_name', 'old_value',
                          'new_value', 'changed_by', 'changed_at', 'archived', 'event_seq'}
               for e in events)
    assert [store.list_agent_registry_audit('org-a', limit=1, offset=i)[0]
            for i in range(len(events))] == events
    assert store.list_agent_registry_audit('org-b') == []


def test_audit_event_seq_is_global_monotonic_across_all_three_sources(store):
    ingest(store, device='d1')
    assert store.set_agent_registry_audit_hold('org-a', True, 'admin')
    identity = store.list_agent_identity_registry('org-a')[0]
    assert store.update_agent_identity_registry(identity['id'], owner='o', purpose='p',
        approval_status='approved', changed_by='admin', client_org_id='org-a')
    ingest(store, [], device='d1')
    store.delete_device('d1')
    assert store.set_agent_registry_audit_hold('org-a', False, 'admin')
    events = store.list_agent_registry_audit('org-a')
    seqs = [e['event_seq'] for e in events]
    assert seqs == sorted(seqs, reverse=True)
    assert len(seqs) == len(set(seqs)) == 6
    assert all(s > 0 for s in seqs)
    with store._conn() as conn:
        assert conn.execute('SELECT next_value FROM audit_event_seq').fetchone()[0] == max(seqs) + 1


def test_audit_cursor_pagination_is_stable_across_archive_moves(store):
    ingest(store, device='archived')
    ingest(store, [], device='archived')
    ingest(store, device='archived')
    ingest(store, [], device='archived')
    before = store.list_agent_registry_audit('org-a')
    assert [e['event_seq'] for e in before] == [3, 2, 1]
    store.delete_device('archived')
    after = store.list_agent_registry_audit('org-a')
    # Archive moves preserve event_seq, so the global order and cursor windows
    # are identical to the pre-archive view.
    assert [(e['event_seq'], e['archived']) for e in after] == [(3, 1), (2, 1), (1, 1)]
    assert [e['event_seq'] for e in before] == [e['event_seq'] for e in after]
    page = store.list_agent_registry_audit('org-a', limit=2, cursor=3)
    assert [e['event_seq'] for e in page] == [2, 1]
    assert all(e['archived'] == 1 for e in page)
    assert store.list_agent_registry_audit('org-a', cursor=1) == []


def test_audit_event_seq_backfill_is_deterministic_and_idempotent(store):
    ingest(store, device='d1')
    ingest(store, [], device='d1')
    ingest(store, device='d1')
    assert store.set_agent_registry_audit_hold('org-a', True, 'admin')
    # Simulate an old-version database: drop the triggers that reference the
    # column, drop the event_seq columns and counter, then re-open to migrate.
    with store._conn() as conn:
        conn.execute('DROP TRIGGER archive_agent_registry_audit_before_delete')
        conn.execute('DROP TRIGGER reset_agent_registry_on_org_change')
        conn.execute('DROP TRIGGER clear_agent_registry_review_date_on_org_change')
        sqlite3_drop_column(conn, 'agent_identity_registry_audit', 'event_seq')
        sqlite3_drop_column(conn, 'agent_registry_audit_hold_events', 'event_seq')
        conn.execute('DROP TABLE audit_event_seq')
    upgraded = AgentStore(store._path)
    with upgraded._conn() as conn:
        live = [tuple(r) for r in conn.execute(
            'SELECT id, event_seq FROM agent_identity_registry_audit ORDER BY id')]
        hold = [tuple(r) for r in conn.execute(
            'SELECT id, event_seq FROM agent_registry_audit_hold_events ORDER BY id')]
    # Order is (changed_at ASC, source_table ASC, id ASC): the two live events
    # share changed_at=2000 and the live table name sorts before the hold table.
    assert [r[1] for r in live] == [1, 2]
    assert [r[1] for r in hold] == [3]
    with upgraded._conn() as conn:
        assert conn.execute('SELECT next_value FROM audit_event_seq').fetchone()[0] == 4
    # Re-opening must not re-backfill or disturb the allocated sequences.
    reopened = AgentStore(store._path)
    with reopened._conn() as conn:
        assert conn.execute('SELECT next_value FROM audit_event_seq').fetchone()[0] == 4
        assert [r['event_seq'] for r in conn.execute(
            'SELECT event_seq FROM agent_identity_registry_audit ORDER BY id')] == [1, 2]


def test_audit_zero_sequence_rows_from_old_version_sort_last(store):
    ingest(store, device='d1')
    ingest(store, [], device='d1')
    # Inject a synthetic old-version row with event_seq=0 and a later changed_at.
    with store._conn() as conn:
        conn.execute('''INSERT INTO agent_registry_audit_hold_events
            (client_org_id, enabled, changed_by, changed_at, event_seq)
            VALUES ('org-a', 1, 'legacy', 5000, 0)''')
    events = store.list_agent_registry_audit('org-a')
    seqs = [e['event_seq'] for e in events]
    # Non-zero sequences sort first (DESC); the 0-sequence legacy row sorts last
    # even though its changed_at is the largest.
    assert seqs == [1, 0]
    assert events[-1]['changed_at'] == 5000


def test_audit_cursor_and_offset_interleave_correctly(store):
    for i in range(5):
        assert store.set_agent_registry_audit_hold('org-a', bool(i % 2 == 0), 'admin')
    events = store.list_agent_registry_audit('org-a')
    assert [e['event_seq'] for e in events] == [5, 4, 3, 2, 1]
    assert [e['event_seq'] for e in store.list_agent_registry_audit('org-a', limit=2)] == [5, 4]
    assert [e['event_seq'] for e in
            store.list_agent_registry_audit('org-a', limit=2, offset=2)] == [3, 2]
    assert [e['event_seq'] for e in
            store.list_agent_registry_audit('org-a', limit=2, cursor=4)] == [3, 2]
    assert [e['event_seq'] for e in
            store.list_agent_registry_audit('org-a', limit=2, cursor=4, offset=1)] == [2, 1]


def test_audit_tenant_isolation_uses_independent_sequences(store):
    ingest(store, device='da', org='org-a')
    ingest(store, [], device='da', org='org-a')
    ingest(store, device='da', org='org-a')
    ingest(store, device='db', org='org-b')
    ingest(store, [], device='db', org='org-b')
    ingest(store, device='db', org='org-b')
    a = store.list_agent_registry_audit('org-a')
    b = store.list_agent_registry_audit('org-b')
    assert [e['event_seq'] for e in a] == [2, 1]
    assert [e['event_seq'] for e in b] == [4, 3]
    # Cursor pagination is scoped: org-b's cursor never exposes org-a's events.
    assert [e['event_seq'] for e in
            store.list_agent_registry_audit('org-b', cursor=4)] == [3]
    assert store.list_agent_registry_audit('org-b', cursor=3) == []
    assert store.list_agent_registry_audit('org-c') == []


def test_audit_large_sequences_survive_sqlite_integer_range(store):
    with store._conn() as conn:
        conn.execute('UPDATE audit_event_seq SET next_value=?', (2**62,))
    assert store.set_agent_registry_audit_hold('org-a', True, 'admin')
    events = store.list_agent_registry_audit('org-a')
    assert events[0]['event_seq'] == 2**62
    with store._conn() as conn:
        assert conn.execute('SELECT next_value FROM audit_event_seq').fetchone()[0] == 2**62 + 1


def sqlite3_drop_column(conn, table, column):
    """Drop a column using reconstructive copy (SQLite < 3.35 has no DROP COLUMN)."""
    cols = [r[1] for r in conn.execute(f'PRAGMA table_info({table})') if r[1] != column]
    collist = ', '.join(cols)
    conn.execute(f'CREATE TABLE _{table}_tmp AS SELECT {collist} FROM {table}')
    conn.execute(f'DROP TABLE {table}')
    conn.execute(f'ALTER TABLE _{table}_tmp RENAME TO {table}')


def test_reported_category_cannot_spoof_mcp_record_kind(store):
    tool = entry()
    tool.update(tool_category='mcp_server', install_path='/private/tool', source='cli_tool')
    ingest(store, [tool], device='a', org='org-a')
    row = store.list_agent_identity_registry('org-a')[0]
    assert row['record_kind'] == 'endpoint_tool'
    assert row['endpoint_location']['install_path'] == '/private/tool'
    assert row['endpoint_location']['source'] == 'cli_tool'


@pytest.mark.parametrize('canonical', [False, True])
def test_registry_requires_review_when_approved_tool_reappears(store, canonical):
    ingest(store, device='a', org='org-a')
    identity = store.list_agent_identity_registry('org-a')[0]
    assert store.update_agent_identity_registry(identity['id'], owner='owner', purpose='work',
        approval_status='approved', changed_by='admin', client_org_id='org-a')
    ingest(store, [], device='a', org='org-a')
    store.upsert_endpoint_ai_inventory('a', 'a', [entry()], record_snapshot=canonical)
    assert store.list_agent_identity_registry('org-a')[0]['approval_status'] == 'under_review'
    events = store.list_agent_registry_audit('org-a')
    assert any(e['field_name'] == 'approval_status' and e['old_value'] == 'approved'
               and e['new_value'] == 'under_review' and e['changed_by'] == 'system:endpoint-change'
               for e in events)


def test_registry_archive_preserves_source_event_order(store):
    ingest(store)
    ingest(store, [])
    ingest(store)
    ingest(store, [])
    with store._conn() as conn:
        before = [tuple(row) for row in conn.execute('''SELECT field_name, old_value, new_value, changed_by, changed_at
            FROM agent_identity_registry_audit ORDER BY id''')]
        conn.execute('PRAGMA reverse_unordered_selects=ON')
        conn.execute('DELETE FROM agent_identity_registry')
        after = [tuple(row) for row in conn.execute('''SELECT field_name, old_value, new_value, changed_by, changed_at
            FROM agent_identity_registry_audit_archive ORDER BY id''')]
    assert after == before


def test_registry_audit_survives_deletion_and_expires_after_one_year(store):
    ingest(store, device='a', org='org-a')
    identity = store.list_agent_identity_registry('org-a')[0]
    assert store.update_agent_identity_registry(identity['id'], owner='owner', purpose='work',
        approval_status='approved', changed_by='admin', client_org_id='org-a')
    store.delete_device('a')
    with store._conn() as conn:
        rows = conn.execute('SELECT * FROM agent_identity_registry_audit_archive').fetchall()
        assert len(rows) == 3
        assert all(row['client_org_id'] == 'org-a' and row['device_id'] == 'a' for row in rows)
        archived_at = rows[0]['archived_at']
        conn.execute('UPDATE agent_identity_registry_audit_archive SET legal_hold=1 WHERE id=?', (rows[0]['id'],))
    assert store.prune_agent_registry_audit(now=archived_at + 365 * 86400) == 0
    assert store.prune_agent_registry_audit(now=archived_at + 1 + 365 * 86400) == 2
    with store._conn() as conn:
        assert conn.execute('SELECT COUNT(*) FROM agent_identity_registry_audit_archive').fetchone()[0] == 1


def test_org_audit_hold_protects_events_archived_after_hold(store):
    ingest(store, device='a', org='org-a')
    identity = store.list_agent_identity_registry('org-a')[0]
    assert store.update_agent_identity_registry(identity['id'], owner='owner', purpose='',
        approval_status='approved', changed_by='admin', client_org_id='org-a')
    assert store.set_agent_registry_audit_hold('org-a', True, 'admin')
    store.delete_device('a')
    with store._conn() as conn:
        rows = conn.execute('SELECT * FROM agent_identity_registry_audit_archive').fetchall()
        assert len(rows) == 2
        archived_at = rows[0]['archived_at']
    assert store.prune_agent_registry_audit(now=archived_at + 366 * 86400) == 0
    assert len(store.list_agent_registry_audit('org-a')) == 3
    assert store.list_agent_registry_audit('org-b') == []
    assert store.set_agent_registry_audit_hold('org-a', False, 'admin')
    assert store.prune_agent_registry_audit(now=archived_at + 366 * 86400) == 2
    assert len(store.list_agent_registry_audit('org-a')) == 2


def test_direct_device_deletion_archives_audit_even_with_foreign_keys_disabled(store):
    ingest(store, device='a', org='org-a')
    row = store.list_agent_identity_registry('org-a')[0]
    assert store.update_agent_identity_registry(row['id'], owner='owner', purpose='',
        approval_status='approved', changed_by='admin', client_org_id='org-a')
    assert store.set_agent_registry_audit_hold('org-a', True, 'admin')
    with sqlite3.connect(store._path) as conn:
        assert conn.execute('PRAGMA foreign_keys').fetchone()[0] == 0
        conn.execute('DELETE FROM devices WHERE device_id=?', ('a',))
        assert conn.execute('SELECT COUNT(*) FROM agent_identity_registry_audit').fetchone()[0] == 0
        assert conn.execute('SELECT COUNT(*) FROM agent_identity_registry_audit_archive').fetchone()[0] == 2
    store.upsert_report('a', 'host', {}, client_org_id='org-a')
    assert store.list_agent_identity_registry('org-a') == []
    assert len(store.list_agent_registry_audit('org-a')) == 3


def test_registry_schema_upgrades_intermediate_database_idempotently(store):
    with store._conn() as conn:
        conn.execute('DROP TRIGGER archive_agent_registry_audit_before_delete')
        conn.execute('DROP TRIGGER reset_agent_registry_on_org_change')
        conn.execute('DROP INDEX idx_agent_registry_archive_retention')
        conn.execute('ALTER TABLE mcp_servers DROP COLUMN server_version')
        conn.execute('ALTER TABLE agent_identity_registry DROP COLUMN is_current')
        conn.execute('ALTER TABLE agent_identity_registry_audit_archive DROP COLUMN archived_at')
        conn.execute('ALTER TABLE agent_identity_registry_audit_archive DROP COLUMN legal_hold')
    upgraded = AgentStore(store._path)
    upgraded = AgentStore(store._path)
    with upgraded._conn() as conn:
        assert 'server_version' in {row['name'] for row in conn.execute('PRAGMA table_info(mcp_servers)')}
        assert 'is_current' in {row['name'] for row in conn.execute('PRAGMA table_info(agent_identity_registry)')}
        archive_cols = {row['name'] for row in conn.execute('PRAGMA table_info(agent_identity_registry_audit_archive)')}
        assert {'archived_at', 'legal_hold'} <= archive_cols


def test_unknown_device_never_scores_before_or_after_first_report(store):
    store.upsert_endpoint_ai_inventory('unknown', 'host', [entry()], record_snapshot=True)
    with store._conn() as conn:
        assert conn.execute('SELECT COUNT(*) FROM agent_identity_registry').fetchone()[0] == 0
        assert conn.execute('SELECT COUNT(*) FROM endpoint_ai_technical_assessments').fetchone()[0] == 0
        assert conn.execute('SELECT COUNT(*) FROM endpoint_ai_snapshots').fetchone()[0] == 1
        assert conn.execute('SELECT COUNT(*) FROM inventory_receipts').fetchone()[0] == 1
    assert store.get_endpoint_technical_assessments() == {}
    store.upsert_report('unknown', 'host', {}, client_org_id='org-a')
    assert current(store)['score'] is None
    assert current(store)['observed_at'] is None
    with store._conn() as conn:
        assert conn.execute('SELECT COUNT(*) FROM endpoint_ai_technical_assessments').fetchone()[0] == 0
    store.upsert_endpoint_ai_inventory('unknown', 'host', [entry()], record_snapshot=True)
    assert current(store)['score'] == 40


def test_pruning_is_per_device_bounded_and_cascades_revisions(store):
    ingest(store, device='other', org='org-b')
    for _ in range(105):
        ingest(store)
    with store._conn() as conn:
        assert dict(conn.execute('SELECT device_id, COUNT(*) FROM endpoint_ai_snapshots '
                                 'GROUP BY device_id').fetchall()) == {'dev': 100, 'other': 1}
        assert conn.execute('SELECT COUNT(*) FROM endpoint_ai_technical_assessments').fetchone()[0] == 101
        assert conn.execute('PRAGMA foreign_key_check').fetchall() == []
    assert current(store, client_org_id='org-a')['score'] == 40
    store.delete_device('dev')
    with store._conn() as conn:
        assert conn.execute('SELECT COUNT(*) FROM endpoint_ai_snapshots').fetchone()[0] == 1
        assert conn.execute('SELECT COUNT(*) FROM endpoint_ai_technical_assessments').fetchone()[0] == 1


def test_snapshot_digest_is_normalized_and_order_independent(store):
    first = ingest(store, [entry(name='B'), entry(name='A')])
    second = ingest(store, [entry(name='A'), entry(name='B')])
    with store._conn() as conn:
        digests = conn.execute('SELECT payload_digest FROM endpoint_ai_snapshots ORDER BY id').fetchall()
    assert first != second
    assert digests[0][0] == digests[1][0]


def test_reads_and_summary_are_read_only_preserve_legacy_bytes_and_do_not_evaluate(store, monkeypatch):
    ingest(store)
    ingest(store)
    with store._conn() as conn:
        conn.execute("UPDATE endpoint_ai_inventory SET risk_dimensions_json=?, risk_provenance_json=?",
                     ('{ "legacy" : 9 }', 'not-json historical provenance'))
    before = database_rows(store)

    def read_only():
        conn = sqlite3.connect(f'file:{store._path}?mode=ro', uri=True)
        conn.row_factory = sqlite3.Row
        return conn

    monkeypatch.setattr(store, '_conn', read_only)
    monkeypatch.setattr(endpoint_technical_assessment, 'evaluate_technical_evidence',
                        lambda *a, **kw: pytest.fail('GET must not evaluate'))
    for _ in range(2):
        assert current(store)['score'] == 40
        summary = store.get_endpoint_technical_assessment_summary('org-a')
        assert summary['total'] == 1
        assert summary['by_status']['FindingsObserved'] == 1
        assert summary['by_score_band']['MODERATE'] == 1
        assert summary['coverage'] == {'evaluated': 3, 'total': 3}
        assert store.list_endpoint_ai_inventory_summary()['by_reported_risk_band']['CRITICAL'] == 1
        assert store.list_endpoint_ai_inventory_summary()['by_risk_band']['NotAssessed'] == 1
        expired = store.get_endpoint_technical_assessment_summary(now=2900)
        assert expired['by_status']['Stale'] == 1
        assert sum(expired['by_score_band'].values()) == 0
    assert database_rows(store) == before


def test_scope_mismatch_hides_history_even_without_scope_trigger(store):
    ingest(store)
    with store._conn() as conn:
        conn.execute('DROP TRIGGER endpoint_ai_scope_invalidation')
        conn.execute("UPDATE devices SET client_org_id='org-b'")
    result = current(store)
    assert result['status'] == 'NotAssessed'
    assert result['observed_at'] is None
    assert result['score'] is None


def test_latest_revision_must_bind_exact_current_snapshot_without_history_fallback(store):
    first = ingest(store)
    ingest(store, [entry(adverse=False)])
    with store._conn() as conn:
        conn.execute('UPDATE endpoint_ai_inventory SET last_snapshot_id=?', (first,))
    result = current(store)
    assert result['status'] == 'NotAssessed'
    assert result['reason'] == 'snapshot_mismatch'
    assert result['observed_at'] is None
    assert result['score'] is None


def test_large_id_filter_uses_bounded_scoped_chunks_not_per_id_queries(store, monkeypatch):
    ingest(store)
    original = store._conn
    statements = []

    def traced():
        conn = original()
        conn.set_trace_callback(statements.append)
        return conn

    monkeypatch.setattr(store, '_conn', traced)
    assert len(store.get_endpoint_technical_assessments(
        inventory_ids=range(1, 5000), client_org_id='org-a')) == 1
    assert statements[:2] == ['PRAGMA query_only=ON', 'BEGIN']
    assert statements[-1] == 'COMMIT'
    assert len(statements[2:-1]) == 10
    for statement in statements[2:-1]:
        assert statement.lstrip().startswith('SELECT')
        assert "d.client_org_id='org-a'" in statement
        ids = statement.rsplit(' AND e.id IN (', 1)[1].removesuffix(')').split(',')
        assert 1 <= len(ids) <= 500


def test_summary_counts_current_rows_once_across_statuses_and_scope(store):
    ingest(store, [entry(name='Finding'), entry(name='Clean', adverse=False)])
    ingest(store, [entry(name='Finding'), entry(name='Clean', adverse=False),
                   {'tool_name': 'Legacy', 'risk_score': 99}])
    ingest(store, device='other', org='org-b')
    summary = store.get_endpoint_technical_assessment_summary('org-a')
    assert summary['total'] == 3
    assert summary['by_status'] == {'NotAssessed': 1, 'Partial': 0,
                                    'FindingsObserved': 1, 'NoFindingsObserved': 1, 'Stale': 0}
    assert summary['by_score_band'] == {'HIGH': 0, 'MODERATE': 1, 'LOW': 0, 'NO_FINDINGS': 1}
    assert summary['coverage'] == {'evaluated': 6, 'total': 9}
    assert store.get_endpoint_technical_assessment_summary()['total'] == 4
    assert store.get_endpoint_technical_assessment_summary('missing')['total'] == 0


def test_future_invalid_observation_cannot_poison_high_water_mark(store):
    ingest(store, [entry(5000)])
    assert current(store)['status'] == 'NotAssessed'
    ingest(store)
    assert current(store)['score'] == 40


def test_page_queries_fetch_only_requested_scoped_rows(store, monkeypatch):
    ingest(store, [entry(name=f'Tool {i}') for i in range(1200)])
    ingest(store, device='other', org='org-b')
    ingest(store, device='unassigned', org='')
    rows = store.list_endpoint_ai_inventory(limit=None)
    scoped_ids = [r['id'] for r in rows if r['device_id'] == 'dev']
    other_id = next(r['id'] for r in rows if r['device_id'] == 'other')
    unassigned_id = next(r['id'] for r in rows if r['device_id'] == 'unassigned')
    wanted = scoped_ids[:200]
    fetched = []
    statements = []
    original = store._conn

    def traced():
        conn = original()

        def record_row(cursor, values):
            row = sqlite3.Row(cursor, values)
            fetched.append(row['id'])
            return row

        conn.row_factory = record_row
        conn.set_trace_callback(statements.append)
        return conn

    monkeypatch.setattr(store, '_conn', traced)
    result = store.get_endpoint_technical_assessments(
        inventory_ids=[*wanted, other_id, unassigned_id, True, False, str(scoped_ids[201]),
                       0, -1, 2**63, 1.0, None, [], {}, *wanted], client_org_id='org-a')
    assert set(result) == set(fetched) == set(wanted)
    assert len(fetched) == 200
    assert len(statements) == 4
    assert statements[:2] == ['PRAGMA query_only=ON', 'BEGIN']
    assert ' AND e.id IN (' in statements[2]
    assert statements[-1] == 'COMMIT'
    fetched.clear()
    assert store.get_endpoint_technical_assessments(
        inventory_ids=[other_id, unassigned_id], client_org_id='org-a') == {}
    assert fetched == []
    assert set(store.get_endpoint_technical_assessments(
        inventory_ids=[other_id, unassigned_id, *wanted], client_org_id='')) == {unassigned_id}


@pytest.mark.parametrize('payload', [
    'broken JSON private/raw/details', b'\xff', '[]', 'null', 'true', '42',
    '"private/raw/details"', '{}', '{"model_version": ["private/raw/details"]}',
])
def test_malformed_latest_row_is_isolated_and_read_only_in_map_and_summary(store, monkeypatch, payload):
    ingest(store, [entry(name='Bad', adverse=False), entry(name='Good')])
    ingest(store, [entry(name='Bad'), entry(name='Good')])
    rows = {r['tool_name']: r['id'] for r in store.list_endpoint_ai_inventory()}
    with store._conn() as conn:
        conn.execute('UPDATE endpoint_ai_technical_assessments SET assessment_json=? '
                     'WHERE id=(SELECT MAX(id) FROM endpoint_ai_technical_assessments WHERE inventory_id=?)',
                     (payload, rows['Bad']))
    before = database_rows(store)
    expected_invalid = endpoint_technical_assessment.empty_technical_assessment('invalid_evidence')
    expected_invalid['evidence_reference'] = reference_for(store, rows['Bad'])

    def read_only():
        conn = sqlite3.connect(f'file:{store._path}?mode=ro', uri=True)
        conn.row_factory = sqlite3.Row
        return conn

    monkeypatch.setattr(store, '_conn', read_only)
    monkeypatch.setattr(endpoint_technical_assessment, 'evaluate_technical_evidence',
                        lambda *a, **kw: pytest.fail('read must not evaluate'))
    results = store.get_endpoint_technical_assessments()
    assert results[rows['Bad']] == expected_invalid
    assert results[rows['Good']]['score'] == 40
    assert 'private/raw/details' not in repr(results)
    summary = store.get_endpoint_technical_assessment_summary()
    assert summary['total'] == 2
    assert summary['by_status']['NotAssessed'] == summary['by_status']['FindingsObserved'] == 1
    assert summary['by_score_band']['MODERATE'] == 1
    assert summary['by_score_band']['NO_FINDINGS'] == 0
    assert summary['coverage'] == {'evaluated': 3, 'total': 6}
    assert database_rows(store) == before


@pytest.mark.parametrize('change', [
    {'model_version': {}}, {'observed_at': []}, {'assessed_at': True},
    {'expires_at': 'private/raw/details'}, {'results': {}},
    {'results': [None, None, None]},
    {'results': [{'check_id': 'listener_binding', 'code': [], 'metadata': {}}] * 3},
    {'status': 'Reviewed', 'score': 100, 'band': 'CRITICAL',
     'coverage': {'evaluated': 10000}, 'source_assurance': 'device_attested',
     'review_status': 'Verified', 'limitations': 'private/raw/details'},
])
@pytest.mark.parametrize('now', [2000, 2899, 2900])
def test_stored_field_validation_and_expiry_match_presenter_for_map_and_summary(store, change, now):
    ingest(store)
    with store._conn() as conn:
        stored = json.loads(conn.execute('SELECT assessment_json FROM endpoint_ai_technical_assessments').fetchone()[0])
        stored.update(change)
        conn.execute('UPDATE endpoint_ai_technical_assessments SET assessment_json=?', (json.dumps(stored),))
        # Summary must not trust denormalized columns over the presenter's facts.
        conn.execute("UPDATE endpoint_ai_technical_assessments SET status='NoFindingsObserved', score=0, coverage=0")
    expected = endpoint_technical_assessment.present_technical_assessment(stored, now=now)
    inventory_id = store.list_endpoint_ai_inventory()[0]['id']
    expected['evidence_reference'] = reference_for(store, inventory_id)
    assert current(store, now=now) == expected
    summary = store.get_endpoint_technical_assessment_summary(now=now)
    assert summary['by_status'][expected['status']] == 1
    assert summary['coverage'] == {'evaluated': expected['coverage']['evaluated'], 'total': 3}
    assert sum(summary['by_score_band'].values()) == int(expected['band'] is not None)
    if expected['band'] is not None:
        assert summary['by_score_band'][expected['band']] == 1


def test_summary_streams_without_materializing_public_assessment_map(store, monkeypatch):
    ingest(store, [entry(name=f'Tool {i}') for i in range(1200)])
    monkeypatch.setattr(store, 'get_endpoint_technical_assessments',
                        lambda **kw: pytest.fail('summary must not build full map'))
    original = endpoint_technical_assessment.present_technical_assessment

    class TrackedAssessment(dict):
        live = 0
        peak = 0

        def __init__(self, value):
            super().__init__(value)
            type(self).live += 1
            type(self).peak = max(type(self).peak, type(self).live)

        def __del__(self):
            type(self).live -= 1

    def tracked(*args, **kwargs):
        return TrackedAssessment(original(*args, **kwargs))

    monkeypatch.setattr(endpoint_technical_assessment, 'present_technical_assessment', tracked)
    summary = store.get_endpoint_technical_assessment_summary('org-a')
    assert summary['total'] == summary['by_status']['FindingsObserved'] == 1200
    assert summary['coverage'] == {'evaluated': 3600, 'total': 3600}
    assert TrackedAssessment.peak <= 2
    assert TrackedAssessment.live == 0


@pytest.mark.parametrize('existing', [False, True])
def test_canonical_duplicate_tool_names_rejected_before_writes(store, monkeypatch, existing):
    if existing:
        ingest(store)
    before = database_rows(store)
    statements = []
    original = store._conn

    def traced():
        conn = original()
        conn.set_trace_callback(statements.append)
        return conn

    monkeypatch.setattr(store, '_conn', traced)
    with pytest.raises(ValueError, match='duplicate tool_name'):
        store.upsert_endpoint_ai_inventory('dev', 'changed', [entry(), entry(adverse=False)],
                                           record_snapshot=True)
    assert not any(s.lstrip().split()[0] in ('INSERT', 'UPDATE', 'DELETE') for s in statements)
    assert database_rows(store) == before


def test_duplicate_rejection_is_exact_name_and_leaves_legacy_behavior_unchanged(store):
    ingest(store, [entry(name='Tool'), entry(name='tool')])
    assert len(store.get_endpoint_technical_assessments()) == 2
    assert store.upsert_endpoint_ai_inventory('dev', 'host', [entry(), entry(adverse=False)]) is None
    assert current(store)['status'] == 'NotAssessed'
    assert len(store.list_inventory_receipts('dev')) == 1


def test_retained_missing_tools_do_not_amplify_assessment_writes_or_reads(store, monkeypatch):
    store.upsert_report('dev', 'host', {}, client_org_id='org-a')
    for batch in range(6):
        entries = [entry(name=f'Historical {batch * 500 + i}') for i in range(500)]
        snapshot = store.upsert_endpoint_ai_inventory('dev', 'host', entries, record_snapshot=True)
        with store._conn() as conn:
            assert conn.execute('SELECT COUNT(*) FROM endpoint_ai_technical_assessments WHERE snapshot_id=?',
                                (snapshot,)).fetchone()[0] == len(entries)
    with store._conn() as conn:
        original = [tuple(r) for r in conn.execute('SELECT * FROM endpoint_ai_technical_assessments ORDER BY id')]
    original_conn = store._conn
    assessed_rows = []

    def traced():
        conn = original_conn()

        def record_row(cursor, values):
            if [column[0] for column in cursor.description] == [
                    'id', 'tool_name', 'technical_observed_at', 'technical_expires_at']:
                assessed_rows.append(values[1])
            return sqlite3.Row(cursor, values)

        conn.row_factory = record_row
        return conn

    monkeypatch.setattr(store, '_conn', traced)
    for entries in ([entry(name='Current')], [], [entry(name='Current'), entry(name='New')], []):
        assessed_rows.clear()
        snapshot = store.upsert_endpoint_ai_inventory('dev', 'host', entries, record_snapshot=True)
        assert set(assessed_rows) == {e['tool_name'] for e in entries}
        assert len(assessed_rows) == len(entries)
        with store._conn() as conn:
            assert conn.execute('SELECT COUNT(*) FROM endpoint_ai_technical_assessments WHERE snapshot_id=?',
                                (snapshot,)).fetchone()[0] == len(entries)
            retained = [tuple(r) for r in conn.execute(
                'SELECT * FROM endpoint_ai_technical_assessments WHERE id<=? ORDER BY id', (original[-1][0],))]
            assert retained == original
    results = store.get_endpoint_technical_assessments()
    assert len(results) == 3002
    assert all(a['status'] == 'NotAssessed' and a['reason'] == 'not_in_snapshot'
               and a['score'] is None and a['observed_at'] is None for a in results.values())


def test_unknown_frames_have_no_evidence_history_or_retroactive_assessments(store, monkeypatch):
    with monkeypatch.context() as patch:
        patch.setattr(endpoint_technical_assessment, 'evaluate_technical_evidence',
                      lambda *a, **kw: pytest.fail('unregistered evidence must not be assessed'))
        patch.setattr(endpoint_technical_assessment, 'validate_technical_evidence',
                      lambda *a, **kw: pytest.fail('unregistered evidence must not be processed'))
        for batch in range(105):
            entries = [entry(name=f'Unknown {batch * 20 + i}') for i in range(20)]
            store.upsert_endpoint_ai_inventory('unknown', 'host', entries, record_snapshot=True)
        assert store.get_endpoint_technical_assessments() == {}
        with store._conn() as conn:
            assert conn.execute('SELECT COUNT(*) FROM endpoint_ai_technical_assessments').fetchone()[0] == 0
            assert conn.execute('SELECT COUNT(*) FROM endpoint_ai_inventory').fetchone()[0] == 2100
            assert conn.execute('SELECT COUNT(*) FROM inventory_receipts').fetchone()[0] == 105
            assert conn.execute('SELECT COUNT(*) FROM endpoint_ai_snapshots').fetchone()[0] == 100
            assert conn.execute('SELECT COUNT(*) FROM endpoint_ai_inventory '
                                'WHERE technical_observed_at IS NOT NULL').fetchone()[0] == 0
            assert conn.execute('PRAGMA foreign_key_check').fetchall() == []
        store.upsert_report('unknown', 'host', {}, client_org_id='org-a')
        before = database_rows(store)
        results = store.get_endpoint_technical_assessments()
        assert len(results) == 2100
        assert all(a['status'] == 'NotAssessed' and a['score'] is None
                   and a['observed_at'] is None for a in results.values())
        assert store.get_endpoint_technical_assessment_summary()['by_status']['NotAssessed'] == 2100
        assert database_rows(store) == before
    fresh_snapshot = store.upsert_endpoint_ai_inventory('unknown', 'host', [entry(name='Unknown 0')],
                                                       record_snapshot=True)
    with store._conn() as conn:
        revisions = conn.execute('SELECT * FROM endpoint_ai_technical_assessments').fetchall()
        assert len(revisions) == 1
        assert revisions[0]['snapshot_id'] == fresh_snapshot
        current_id = revisions[0]['inventory_id']
    results = store.get_endpoint_technical_assessments()
    assert results[current_id]['score'] == 40
    assert all(a['score'] is None and a['reason'] == 'not_in_snapshot'
               for inventory_id, a in results.items() if inventory_id != current_id)


def test_absent_membership_precedes_snapshot_and_malformed_history_but_not_scope(store, monkeypatch):
    ingest(store)
    ingest(store, [])
    with store._conn() as conn:
        conn.execute("UPDATE endpoint_ai_technical_assessments SET assessment_json='malformed/private'")
    monkeypatch.setattr('storage.json.loads', lambda *a, **kw: pytest.fail('invisible history must not be decoded'))
    assert current(store)['reason'] == 'not_in_snapshot'
    assert store.get_endpoint_technical_assessment_summary()['by_status']['NotAssessed'] == 1
    with store._conn() as conn:
        conn.execute('DROP TRIGGER endpoint_ai_scope_invalidation')
        conn.execute("UPDATE devices SET client_org_id='org-b'")
    assert current(store, client_org_id='org-b')['reason'] == 'scope_mismatch'
    assert store.get_endpoint_technical_assessments(client_org_id='org-a') == {}


def test_unknown_frame_receipt_failure_rolls_back_all_writes(store):
    before = database_rows(store)
    with store._conn() as conn:
        conn.execute("""CREATE TRIGGER fail_unknown_receipt BEFORE INSERT ON inventory_receipts
            BEGIN SELECT RAISE(ABORT, 'receipt failed'); END""")
    with pytest.raises(sqlite3.IntegrityError, match='receipt failed'):
        store.upsert_endpoint_ai_inventory('unknown', 'host', [entry()], record_snapshot=True)
    assert database_rows(store) == before


def test_replayed_observation_does_not_rewrite_unchanged_high_water_mark(store, monkeypatch):
    ingest(store)
    statements = []
    original = store._conn

    def traced():
        conn = original()
        conn.set_trace_callback(statements.append)
        return conn

    monkeypatch.setattr(store, '_conn', traced)
    ingest(store)
    assert not any('SET technical_observed_at=' in statement for statement in statements)
    assert current(store)['expires_at'] == 2900


def test_evidence_reference_uses_actual_server_rows_with_stable_same_second_ties(store, monkeypatch):
    reported = entry()
    forged = {'snapshot_id': 999, 'assessment_id': 998, 'received_at': 997}
    reported['evidence_reference'] = forged
    reported['technical_assessment'] = {'evidence_reference': forged, 'score': 0}
    reported['risk_provenance']['evidence_reference'] = forged
    first_snapshot = ingest(store, [reported])
    inventory_id = store.list_endpoint_ai_inventory()[0]['id']
    first = current(store)['evidence_reference']
    assert first == reference_for(store, inventory_id)
    assert first['snapshot_id'] == first_snapshot
    assert first['received_at'] == 2000
    second_snapshot = ingest(store, [reported])
    expected = reference_for(store, inventory_id)
    assert expected['snapshot_id'] == second_snapshot > first_snapshot
    assert expected['assessment_id'] > first['assessment_id']
    assert expected['received_at'] == first['received_at']
    # A JSON property in a stored record is still not the source of reference authority.
    with store._conn() as conn:
        stored = json.loads(conn.execute('SELECT assessment_json FROM endpoint_ai_technical_assessments '
                                          'WHERE id=?', (expected['assessment_id'],)).fetchone()[0])
        stored['evidence_reference'] = forged
        conn.execute('UPDATE endpoint_ai_technical_assessments SET assessment_json=? WHERE id=?',
                     (json.dumps(stored), expected['assessment_id']))
    before = database_rows(store)

    def read_only():
        conn = sqlite3.connect(f'file:{store._path}?mode=ro', uri=True)
        conn.row_factory = sqlite3.Row
        return conn

    monkeypatch.setattr(store, '_conn', read_only)
    for now in (2000, 2899, 2900, 4000):
        assessment = current(store, now=now)
        assert assessment['evidence_reference'] == expected != forged
        assert set(assessment['evidence_reference']) == {'snapshot_id', 'assessment_id', 'received_at'}
        assert all(type(value) is int for value in assessment['evidence_reference'].values())
        projected = project_endpoint_ai_risk(
            {'technical_assessment': {'evidence_reference': forged}},
            technical_assessment=assessment, ts_now=now)
        assert projected['technical_assessment']['evidence_reference'] == expected
        assert 'technical_assessment' not in project_endpoint_ai_risk(
            {'technical_assessment': assessment}, ts_now=now)
        if now >= 2900:
            assert assessment['status'] == 'Stale'
            assert assessment['score'] is None
    assert database_rows(store) == before


@pytest.mark.parametrize('invalidation', [
    'scope', 'scope_without_trigger', 'absent', 'legacy', 'manual_null',
    'snapshot_mismatch', 'snapshot_deleted', 'pruned', 'inventory_deleted', 'device_deleted',
])
def test_evidence_reference_never_leaks_from_invalidated_deleted_or_pruned_context(store, invalidation):
    first = ingest(store)
    ingest(store)
    inventory_id = store.list_endpoint_ai_inventory()[0]['id']
    assert current(store).get('evidence_reference')
    if invalidation == 'scope':
        store.set_device_client_org('dev', 'org-b')
    elif invalidation == 'scope_without_trigger':
        with store._conn() as conn:
            conn.execute('DROP TRIGGER endpoint_ai_scope_invalidation')
            conn.execute("UPDATE devices SET client_org_id='org-b' WHERE device_id='dev'")
    elif invalidation == 'absent':
        ingest(store, [])
    elif invalidation == 'legacy':
        store.upsert_endpoint_ai_inventory('dev', 'host', [entry()])
    elif invalidation == 'manual_null':
        with store._conn() as conn:
            conn.execute('UPDATE endpoint_ai_inventory SET last_snapshot_id=NULL')
    elif invalidation == 'snapshot_mismatch':
        with store._conn() as conn:
            conn.execute('UPDATE endpoint_ai_inventory SET last_snapshot_id=?', (first,))
    elif invalidation == 'snapshot_deleted':
        with store._conn() as conn:
            conn.execute('DELETE FROM endpoint_ai_snapshots WHERE id=(SELECT MAX(id) FROM endpoint_ai_snapshots)')
    elif invalidation == 'pruned':
        for _ in range(100):
            ingest(store, [])
        with store._conn() as conn:
            assert conn.execute('SELECT COUNT(*) FROM endpoint_ai_technical_assessments').fetchone()[0] == 0
    elif invalidation == 'inventory_deleted':
        store.delete_device_endpoint_ai_inventory('dev')
    else:
        store.delete_device('dev')
    results = store.get_endpoint_technical_assessments(inventory_ids=[inventory_id])
    assert all(not a.get('evidence_reference') and a['score'] is None for a in results.values())
    if invalidation in ('inventory_deleted', 'device_deleted'):
        assert results == {}
    if invalidation.startswith('scope'):
        assert store.get_endpoint_technical_assessments(client_org_id='org-a') == {}


@pytest.mark.parametrize('received_at', [-1, 253402300800, 'private/receipt', 1.5])
def test_reference_omits_invalid_server_timestamp_without_exposing_details(store, received_at):
    ingest(store)
    with store._conn() as conn:
        conn.execute('UPDATE endpoint_ai_snapshots SET received_at=?', (received_at,))
    assessment = current(store)
    assert assessment['score'] == 40
    assert not assessment.get('evidence_reference')
    assert 'private/receipt' not in repr(assessment)


def test_unregistered_snapshot_does_not_gain_evidence_reference_on_registration(store):
    store.upsert_endpoint_ai_inventory('unknown', 'host', [entry()], record_snapshot=True)
    store.upsert_report('unknown', 'host', {}, client_org_id='org-a')
    assert not current(store).get('evidence_reference')
    snapshot = store.upsert_endpoint_ai_inventory('unknown', 'host', [entry()], record_snapshot=True)
    assert current(store)['evidence_reference']['snapshot_id'] == snapshot


@pytest.mark.parametrize('read_kind', ['summary', 'id_chunks'])
@pytest.mark.parametrize('change_scope', [False, True])
def test_paused_technical_reader_does_not_block_ingest_and_keeps_one_snapshot(
        store, monkeypatch, read_kind, change_scope):
    entries = [entry(name=f'Tool {i}') for i in range(500)]
    first_snapshot = ingest(store, entries)
    other_snapshot = ingest(store, device='other')
    old_rows = store.list_endpoint_ai_inventory(limit=None)
    ids = [row['id'] for row in old_rows]
    assert len(ids) == 501
    paused = threading.Event()
    release = threading.Event()
    reader_id = []
    reader_connections = []
    reader_statements = []
    original_conn = store._conn
    original_present = endpoint_technical_assessment.present_technical_assessment

    def traced():
        conn = original_conn()
        if threading.get_ident() == reader_id[0]:
            reader_connections.append(conn)
            conn.set_trace_callback(reader_statements.append)
        return conn

    def slow_present(*args, **kwargs):
        if threading.get_ident() == reader_id[0] and not paused.is_set():
            assert reader_connections[0].execute('PRAGMA query_only').fetchone()[0] == 1
            paused.set()
            assert release.wait(10), 'test did not release paused presenter'
        return original_present(*args, **kwargs)

    def read():
        reader_id.append(threading.get_ident())
        if read_kind == 'summary':
            return store.get_endpoint_technical_assessment_summary(client_org_id='org-a')
        return store.get_endpoint_technical_assessments(inventory_ids=ids, client_org_id='org-a')

    def write():
        if change_scope:
            store.set_device_client_org('dev', 'org-b')
            store.set_device_client_org('other', 'org-b')
        updated = [entry(name=e['tool_name'], adverse=False) for e in entries]
        return (
            store.upsert_endpoint_ai_inventory('dev', 'host', updated, record_snapshot=True),
            store.upsert_endpoint_ai_inventory('other', 'host', [entry(adverse=False)], record_snapshot=True),
        )

    monkeypatch.setattr(store, '_conn', traced)
    monkeypatch.setattr(endpoint_technical_assessment, 'present_technical_assessment', slow_present)
    with ThreadPoolExecutor(max_workers=2) as executor:
        reader = executor.submit(read)
        try:
            assert paused.wait(10), 'summary did not reach presenter'
            writer = executor.submit(write)
            new_snapshots = writer.result(timeout=5)
            assert not reader.done()
            assert not release.is_set()
            # Both canonical transactions are fully committed while the old reader waits.
            with original_conn() as conn:
                assert conn.execute('SELECT COUNT(*) FROM endpoint_ai_snapshots').fetchone()[0] == 4
                assert conn.execute('SELECT COUNT(*) FROM inventory_receipts').fetchone()[0] == 4
                assert conn.execute('SELECT COUNT(*) FROM endpoint_ai_technical_assessments').fetchone()[0] == 1002
        finally:
            release.set()
        result = reader.result(timeout=10)

    if read_kind == 'summary':
        assert result['total'] == result['by_status']['FindingsObserved'] == 501
        assert result['by_status']['NotAssessed'] == result['by_status']['NoFindingsObserved'] == 0
        assert result['coverage'] == {'evaluated': 1503, 'total': 1503}
    else:
        assert set(result) == set(ids)
        assert all(a['status'] == 'FindingsObserved' and a['score'] == 40 for a in result.values())
        assert {a['evidence_reference']['snapshot_id'] for a in result.values()} == {
            first_snapshot, other_snapshot}
    assert len(reader_connections) == 1
    with pytest.raises(sqlite3.ProgrammingError, match='closed'):
        reader_connections[0].execute('SELECT 1')
    assert reader_statements[:2] == ['PRAGMA query_only=ON', 'BEGIN']
    assert reader_statements[-1] == 'COMMIT'
    assert all(statement.lstrip().split()[0] in ('PRAGMA', 'BEGIN', 'SELECT', 'COMMIT')
               for statement in reader_statements)
    selects = [s for s in reader_statements if s.lstrip().startswith('SELECT')]
    assert len(selects) == (1 if read_kind == 'summary' else 2)
    assert all("d.client_org_id='org-a'" in statement for statement in selects)
    if read_kind == 'id_chunks':
        assert all(len(s.rsplit(' AND e.id IN (', 1)[1].removesuffix(')').split(',')) <= 500
                   for s in selects)
    latest = store.get_endpoint_technical_assessment_summary(client_org_id='org-b' if change_scope else 'org-a')
    assert latest['total'] == latest['by_status']['NoFindingsObserved'] == 501
    assert latest['by_status']['FindingsObserved'] == latest['by_status']['NotAssessed'] == 0
    assert {a['evidence_reference']['snapshot_id'] for a in store.get_endpoint_technical_assessments().values()} == set(new_snapshots)
    if change_scope:
        assert store.get_endpoint_technical_assessment_summary(client_org_id='org-a')['total'] == 0
