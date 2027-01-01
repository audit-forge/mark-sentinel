"""Exercise the previous implementation against an upgraded temporary database."""

import ast
import io
import json
import subprocess
from types import MethodType
from unittest.mock import Mock

import pytest

import server
import storage


LEGACY_COMMIT = '9b01843a78915b6a4153517bede688d2eb53e9b0'


def legacy_method(path, class_name, method_name, namespace):
    try:
        source = subprocess.run(['git', 'show', f'{LEGACY_COMMIT}:{path}'], check=True,
                                capture_output=True, text=True).stdout
    except (FileNotFoundError, subprocess.CalledProcessError):
        pytest.skip('previous implementation is unavailable in this checkout')
    tree = ast.parse(source)
    cls = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == class_name)
    method = next(node for node in cls.body if isinstance(node, ast.FunctionDef) and node.name == method_name)
    module = ast.fix_missing_locations(ast.Module(body=[method], type_ignores=[]))
    scope = vars(namespace).copy()
    exec(compile(module, f'{LEGACY_COMMIT}:{path}', 'exec'), scope)
    return scope[method_name]


def test_previous_server_reads_and_preserves_date_but_rejects_date_payload(tmp_path):
    store = storage.AgentStore(tmp_path / 'registry.db')
    store.upsert_report('device', 'device', {}, client_org_id='org')
    store.upsert_endpoint_ai_inventory('device', 'device', [{'tool_name': 'Tool', 'risk_score': 0}],
                                       record_snapshot=True)
    row = store.list_agent_identity_registry('org')[0]
    assert store.update_agent_identity_registry(row['id'], owner='', purpose='', approval_status='unapproved',
                                                changed_by='admin', next_review_due_date='2030-01-02')
    for name in ('list_agent_identity_registry', 'update_agent_identity_registry'):
        setattr(store, name, MethodType(legacy_method('storage.py', 'AgentStore', name, storage), store))
    row = store.list_agent_identity_registry('org')[0]
    assert row['next_review_due_date'] == '2030-01-02'

    handler = object.__new__(server._Handler)
    handler._session_user = Mock(return_value={'role': 'admin', 'email': 'admin@example.test'})
    handler._scoped_client_org = Mock(return_value='org')
    handler._agent_registry_store = Mock(return_value=store)
    handler._json = Mock()
    post = MethodType(legacy_method('server.py', '_Handler', '_api_update_agent_identity_registry', server), handler)
    body = {'owner': 'owner', 'purpose': 'purpose', 'approval_status': 'approved',
            'observation_revision': row['observation_revision'], 'next_review_due_date': None}

    def send():
        raw = json.dumps(body).encode()
        handler.headers = {'Content-Length': str(len(raw))}
        handler.rfile = io.BytesIO(raw)
        handler._json.reset_mock()
        post(str(row['id']))

    send()
    handler._json.assert_called_once_with({'error': 'invalid registry update'}, 400)
    assert store.list_agent_identity_registry('org')[0]['next_review_due_date'] == '2030-01-02'
    del body['next_review_due_date']
    send()
    handler._json.assert_called_once_with({'ok': True}, 200)
    updated = store.list_agent_identity_registry('org')[0]
    assert updated['owner'] == 'owner'
    assert updated['next_review_due_date'] == '2030-01-02'
