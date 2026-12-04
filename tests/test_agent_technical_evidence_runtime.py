import builtins
import json
import sys
from unittest.mock import Mock

import pytest

import agent
import shadow_ai_inventory as inventory
from connectors import endpoint_technical_assessment as engine
from connectors import endpoint_technical_evidence as collector


@pytest.fixture
def facts(monkeypatch):
    # Exercise the actual collector with only synthetic host context.
    monkeypatch.setattr(collector, '_current_context', lambda: (None, None))
    return collector.collect_endpoint_technical_evidence(
        [{'tool_name': 'OpenCode'}], observed_at=1000)['OpenCode']


@pytest.mark.parametrize('delivered', [True, False])
@pytest.mark.parametrize('failure', [None, 'os', 'runtime', 'type', 'key', 'attribute',
                                   'exception', 'invalid', 'freeform', 'import'])
@pytest.mark.parametrize('empty', [True, False])
def test_cycle_preserves_inventory_and_delivery(monkeypatch, caplog, facts,
                                               delivered, failure, empty):
    entries = [] if empty else [
        {'tool_name': 'OpenCode', 'risk_score': 80, 'risk_band': 'CRITICAL'},
        {'tool_name': 'Other', 'risk_score': 30}]
    original = json.loads(json.dumps(entries))
    monkeypatch.setattr(inventory, 'build_inventory_snapshot', lambda config: entries)
    monkeypatch.setattr(agent, '_device_id', lambda: 'device')
    monkeypatch.setenv('SENTINEL_HOSTNAME', 'host')
    returned = {'OpenCode': facts, 'Other': facts}
    if failure == 'invalid':
        returned = []
    elif failure == 'freeform':
        returned = {'OpenCode': dict(facts, secret='SECRET')}
    collect = Mock(return_value=returned)
    errors = {'os': OSError, 'runtime': RuntimeError, 'type': TypeError,
              'key': KeyError, 'attribute': AttributeError, 'exception': Exception}
    if failure in errors:
        collect.side_effect = errors[failure]('SECRET')
    monkeypatch.setattr(collector, 'collect_endpoint_technical_evidence', collect)
    if failure == 'import':
        original_import = builtins.__import__

        def missing(name, *args, **kwargs):
            if name == 'connectors.endpoint_technical_evidence':
                raise ImportError('SECRET')
            return original_import(name, *args, **kwargs)

        monkeypatch.setattr(builtins, '__import__', missing)
    report = Mock(return_value=delivered)
    monkeypatch.setattr(agent, '_report_ai_inventory', report)
    assert agent.run_endpoint_inventory_cycle({}) is delivered
    expected = json.loads(json.dumps(original))
    if not empty and failure is None:
        expected[0]['technical_evidence'] = engine.validate_technical_evidence(facts)
    report.assert_called_once_with(expected, {}, 'device', 'host')
    assert entries == original
    assert 'SECRET' not in caplog.text
    if failure:
        warning, = [record for record in caplog.records
                    if record.getMessage().startswith('Endpoint technical evidence')]
        assert warning.getMessage() == 'Endpoint technical evidence unavailable (non-fatal)'
        assert warning.exc_info is None


def test_technical_report_keeps_configured_transport(monkeypatch, facts):
    device_token = 'D' * 43
    request = Mock()
    request.__enter__ = Mock(return_value=Mock(status=200))
    request.__exit__ = Mock(return_value=False)
    send = Mock(return_value=request)
    monkeypatch.setattr(agent, '_urlopen', send)
    monkeypatch.setattr(agent.platform, 'platform', lambda: 'fixture')
    entries = [{'tool_name': 'OpenCode', 'risk_score': 80, 'risk_band': 'CRITICAL',
                'technical_evidence': facts}]
    assert agent._report_ai_inventory(entries, {'server': 'https://fixture.invalid/',
                                               'device_token': device_token,
                                               'token': device_token}, 'device', 'host')
    req = send.call_args.args[0]
    assert req.full_url == 'https://fixture.invalid/api/agent/ai-inventory'
    assert req.get_header('Authorization') == f'Bearer {device_token}'
    assert json.loads(req.data) == {'device_id': 'device', 'hostname': 'host',
                                    'platform': 'fixture', 'entries': entries}
    assert send.call_args.kwargs == {'timeout': 20}


@pytest.mark.parametrize('failure', [None, 'collector', 'engine', 'report', 'import'])
def test_technical_verifier_is_early_isolated_and_restores(monkeypatch, caplog, failure):
    monkeypatch.setattr(sys, 'argv', ['agent', '--verify-endpoint-technical-runtime',
                                     '--daemon', '--install-service', '--uninstall-service',
                                     '--config', '/must-not-read/config.json'])
    forbidden = Mock(side_effect=AssertionError('unexpected host action'))
    monkeypatch.setattr(agent._urlreq, 'build_opener', forbidden)
    for name in ('load_config', '_set_process_name', '_device_id', '_urlopen',
                 '_install_service', '_uninstall_service', '_restore_agent_binary',
                 'run_endpoint_inventory_cycle', '_scan_ai_tool_processes', 'run_cycle'):
        monkeypatch.setattr(agent, name, forbidden)
    for name in ('_current_context', '_owner_home', '_open_metadata'):
        monkeypatch.setattr(collector, name, forbidden)
    monkeypatch.setattr(collector.psutil, 'process_iter', forbidden)
    monkeypatch.setattr(collector.psutil, 'Process', forbidden)
    monkeypatch.setattr(inventory, 'build_inventory_snapshot', forbidden)
    originals = [(obj, name, getattr(obj, name)) for obj, names in (
        (collector, ('_current_context', '_owner_home', '_open_metadata',
                     '_credentials', '_command')),
        (collector.psutil, ('process_iter', 'Process')),
        (agent, ('_urlopen',)), (agent.platform, ('platform',))) for name in names]
    collect = Mock(wraps=collector.collect_endpoint_technical_evidence)
    evaluate = Mock(wraps=engine.evaluate_technical_evidence)
    monkeypatch.setattr(collector, 'collect_endpoint_technical_evidence', collect)
    monkeypatch.setattr(engine, 'evaluate_technical_evidence', evaluate)
    if failure == 'collector':
        collect.side_effect = RuntimeError('SECRET')
    elif failure == 'engine':
        evaluate.return_value = {'score': 0}
    elif failure == 'report':
        monkeypatch.setattr(agent, '_report_ai_inventory', lambda *args: False)
    elif failure == 'import':
        monkeypatch.setitem(sys.modules, 'connectors.endpoint_technical_evidence', None)
        # from-package imports may use the already cached package attribute.
        import connectors
        monkeypatch.delattr(connectors, 'endpoint_technical_evidence')
    if failure:
        with pytest.raises(SystemExit) as exc:
            agent.main()
        assert exc.value.code == 1
    else:
        agent.main()
        assert collect.call_count == 2
        assert evaluate.call_count == 3
    for obj, name, original in originals:
        assert getattr(obj, name) is original
    forbidden.assert_not_called()
    assert 'SECRET' not in caplog.text
