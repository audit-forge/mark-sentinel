import builtins
import sys
from unittest.mock import Mock

import pytest

import agent
import shadow_ai_inventory as inventory


def test_inventory_verifier_has_no_host_or_service_actions(monkeypatch):
    monkeypatch.setattr(sys, 'argv', ['agent', '--verify-endpoint-inventory-runtime',
                                     '--daemon', '--install-service', '--uninstall-service',
                                     '--config', '/nonexistent/client-config.json'])
    forbidden = Mock(side_effect=AssertionError('unexpected host action'))
    for name in ('load_config', '_set_process_name', '_device_id', '_urlopen',
                 '_install_service', '_uninstall_service', '_restore_agent_binary',
                 'run_endpoint_inventory_cycle', '_scan_ai_tool_processes'):
        monkeypatch.setattr(agent, name, forbidden)
    monkeypatch.setattr(inventory, 'discover_installed_ai_tools', forbidden)
    monkeypatch.setattr(inventory, 'discover_running_ai_processes', forbidden)
    builder = Mock(wraps=inventory.build_inventory_snapshot)
    monkeypatch.setattr(inventory, 'build_inventory_snapshot', builder)

    agent.main()

    assert builder.call_count == 2
    assert inventory.discover_installed_ai_tools is forbidden
    assert inventory.discover_running_ai_processes is forbidden
    forbidden.assert_not_called()


@pytest.mark.parametrize('failure', ['import', 'builder', 'invalid_snapshot', 'invalid_empty'])
def test_inventory_verifier_fails_closed(monkeypatch, failure):
    monkeypatch.setattr(sys, 'argv', ['agent', '--verify-endpoint-inventory-runtime'])
    installed = inventory.discover_installed_ai_tools
    running = inventory.discover_running_ai_processes
    if failure == 'import':
        original = builtins.__import__

        def missing(name, *args, **kwargs):
            if name == 'shadow_ai_inventory':
                raise ModuleNotFoundError(name)
            return original(name, *args, **kwargs)

        monkeypatch.setattr(builtins, '__import__', missing)
    elif failure == 'builder':
        monkeypatch.setattr(inventory, 'build_inventory_snapshot',
                            Mock(side_effect=RuntimeError('broken builder')))
    elif failure == 'invalid_snapshot':
        monkeypatch.setattr(inventory, 'build_inventory_snapshot', lambda config: [])
    else:
        original_builder = inventory.build_inventory_snapshot
        monkeypatch.setattr(inventory, 'build_inventory_snapshot',
                            lambda config: original_builder(config) if config else [{}])
    with pytest.raises(SystemExit) as exc:
        agent.main()
    assert exc.value.code == 1
    assert inventory.discover_installed_ai_tools is installed
    assert inventory.discover_running_ai_processes is running


@pytest.mark.parametrize('failure', ['import', 'builder', None])
@pytest.mark.parametrize('entries', [[], [{'tool_name': 'Claude Code'}]])
def test_inventory_cycle_errors_do_not_report_empty_success(monkeypatch, failure, entries):
    monkeypatch.setattr('connectors.endpoint_technical_evidence.collect_endpoint_technical_evidence',
                        Mock(return_value={}))
    monkeypatch.setattr(agent, '_device_id', lambda: 'fixture-device')
    monkeypatch.setenv('SENTINEL_HOSTNAME', 'fixture-host')
    report = Mock(return_value=True)
    monkeypatch.setattr(agent, '_report_ai_inventory', report)
    monkeypatch.setattr(inventory, 'build_inventory_snapshot', Mock(return_value=entries))
    if failure == 'import':
        monkeypatch.setitem(sys.modules, 'shadow_ai_inventory', None)
    elif failure == 'builder':
        monkeypatch.setattr(inventory, 'build_inventory_snapshot',
                            Mock(side_effect=RuntimeError('scan failed')))
    config = {}
    assert agent.run_endpoint_inventory_cycle(config) is (failure is None)
    if failure:
        report.assert_not_called()
    else:
        report.assert_called_once_with(entries, config, 'fixture-device', 'fixture-host')
