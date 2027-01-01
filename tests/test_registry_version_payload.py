"""Version reporting differs between endpoint inventory and MCP observations."""

import server
from storage import AgentStore


def test_endpoint_inventory_ignores_uncontracted_version_fields(tmp_path):
    store = AgentStore(tmp_path / 'agents.db')
    store.upsert_report('d', 'host', {}, client_org_id='org-a')
    handler = object.__new__(server._Handler)
    payload = {'tool_name': 'Tool', 'risk_score': 0, 'risk_band': 'LOW',
               'version': '1.2', 'agent_version': '3.4', 'tool_version': '5.6'}
    clean = handler._validate_ai_inventory_entries([payload])
    assert clean is not None
    assert not {'version', 'agent_version', 'tool_version'} & clean[0].keys()
    store.upsert_endpoint_ai_inventory('d', 'host', clean, record_snapshot=True)
    row = store.list_agent_identity_registry('org-a')[0]
    assert row['agent_version'] == ''
    assert store.update_agent_identity_registry(row['id'], owner='', purpose='',
        approval_status='approved', changed_by='admin', client_org_id='org-a')
    payload['version'] = '2.0'
    store.upsert_endpoint_ai_inventory('d', 'host', handler._validate_ai_inventory_entries([payload]),
                                       record_snapshot=True)
    row = store.list_agent_identity_registry('org-a')[0]
    assert row['agent_version'] == ''
    assert row['approval_status'] == 'approved'


def test_mcp_version_change_invalidates_approval_and_preserves_review_date(tmp_path):
    store = AgentStore(tmp_path / 'agents.db')
    store.upsert_report('d', 'host', {}, client_org_id='org-a')
    result = {'host': 'localhost', 'server_name': 'MCP', 'server_version': '1.0'}
    store.upsert_mcp_batch('d', 'host', [result])
    row = store.list_agent_identity_registry('org-a')[0]
    assert row['agent_version'] == '1.0'
    assert store.update_agent_identity_registry(row['id'], owner='', purpose='',
        approval_status='approved', changed_by='admin', client_org_id='org-a',
        next_review_due_date='2030-01-02')
    store.upsert_mcp_batch('d', 'host', [dict(result, server_version='2.0')])
    row = store.list_agent_identity_registry('org-a')[0]
    assert (row['agent_version'], row['approval_status'], row['next_review_due_date']) == (
        '2.0', 'under_review', '2030-01-02')
