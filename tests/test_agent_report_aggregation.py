from copy import deepcopy
from itertools import permutations
from unittest.mock import Mock

import pytest

import agent


def _finding(status='PASS', severity='LOW', check_id='CHECK-1', **extra):
    return {'check_id': check_id, 'status': status, 'severity': severity, **extra}


def _report(*findings, target='target-a', profile='default', **extra):
    return {'target': target, 'profile': profile, 'findings': list(findings), **extra}


@pytest.mark.parametrize('statuses', [
    ('SKIP', 'PASS'), ('PASS', 'WARN'), ('WARN', 'FAIL'), ('PASS', 'FAIL'),
])
def test_status_precedes_severity_in_any_scan_order(statuses):
    reports = [_report(_finding(statuses[0], 'CRITICAL')),
               _report(_finding(statuses[1], 'INFO'), target='target-b')]
    results = [agent._merge_reports(list(order)) for order in permutations(reports)]
    assert results[0]['findings'] == results[1]['findings']
    assert results[0]['findings'][0]['status'] == statuses[1]
    assert len(results[0]['findings'][0]['occurrences']) == 2


@pytest.mark.parametrize('lower,higher', [
    ('UNKNOWN', 'INFO'), ('INFO', 'LOW'), ('LOW', 'MEDIUM'),
    ('MEDIUM', 'HIGH'), ('HIGH', 'CRITICAL'),
])
def test_severity_breaks_status_ties_in_any_scan_order(lower, higher):
    reports = [_report(_finding('FAIL', lower)), _report(_finding('FAIL', higher))]
    results = [agent._merge_reports(list(order)) for order in permutations(reports)]
    assert results[0]['findings'] == results[1]['findings']
    assert results[0]['findings'][0]['severity'] == higher


def test_equal_rank_retains_original_sources_without_recursive_occurrences():
    first = _finding('FAIL', 'HIGH', evidence=['first'], occurrences=[{'old': True}])
    second = _finding('FAIL', 'HIGH', evidence=['second'])
    reports = [_report(first), _report(second),
               _report(first, target='target-b'), _report(first, profile='healthcare')]
    results = [agent._merge_reports(reports), agent._merge_reports(reports[::-1])]
    assert results[0]['findings'] == results[1]['findings']
    sources = results[0]['findings'][0]['occurrences']
    assert len(sources) == 4
    assert all('occurrences' not in source for source in sources)
    assert {source['target'] for source in sources} == {'target-a', 'target-b'}
    assert {source['profile'] for source in sources} == {'default', 'healthcare'}
    assert {tuple(source['evidence']) for source in sources} == {('first',), ('second',)}


def test_single_report_deduplicates_recomputes_summary_and_preserves_metadata():
    report = _report(
        _finding(), _finding('FAIL', 'CRITICAL'), _finding('FAIL', 'CRITICAL'),
        _finding('FAIL', 'CRITICAL', 'CHECK-2'), _finding('SKIP', check_id='CHECK-3'),
        _finding('WARN', check_id='CHECK-4'), _finding(check_id='CHECK-5'),
        summary={'fail': 999}, observed_at=100, custom={'nested': ['retained']},
    )
    original = deepcopy(report)
    merged = agent._merge_reports([report])
    assert merged['summary'] == {
        'total_evaluated': 4, 'pass': 1, 'warn': 1, 'fail': 2, 'skip': 1,
        'has_critical_fail': True, 'critical_count': 2,
    }
    assert len(merged['findings'][0]['occurrences']) == 2
    assert merged['custom'] == report['custom']
    assert merged['observed_at'] == 100
    assert merged['scan_coverage'] == _coverage(1, 1)
    assert report == original
    merged['custom']['nested'].append('changed')
    merged['findings'][0]['occurrences'][0]['status'] = 'changed'
    assert report == original


def test_inventory_semantics_and_input_isolation_are_preserved():
    first = _finding('WARN', evidence=['model-a'], details='inventory')
    second = _finding('WARN', evidence=['model-b'], details='inventory')
    reports = [_report(first, inventory_findings=[first]),
               _report(second, inventory_findings=[deepcopy(first), second])]
    original = deepcopy(reports)
    merged = agent._merge_reports(reports)
    assert merged['inventory_findings'] == [first, second]
    assert reports == original
    merged['inventory_findings'][0]['evidence'].append('changed')
    merged['findings'][0]['evidence'].append('changed')
    assert reports == original


def _coverage(expected, completed):
    return {'model_version': 'scanner_coverage_v1', 'expected_scans': expected,
            'completed_scans': completed, 'failed_scans': expected - completed,
            'aggregation_version': 'worst_check_v1'}


def test_empty_merge_is_safe(monkeypatch):
    monkeypatch.setattr(agent.time, 'time', lambda: 1234.9)
    merged = agent._merge_reports([])
    assert merged['findings'] == merged['inventory_findings'] == []
    assert merged['summary'] == {
        'total_evaluated': 0, 'pass': 0, 'warn': 0, 'fail': 0, 'skip': 0,
        'has_critical_fail': False, 'critical_count': 0,
    }
    assert merged['scan_coverage'] == _coverage(0, 0)
    assert merged['observed_at'] == 1234


def test_merge_preserves_earliest_observation_time(monkeypatch):
    monkeypatch.setattr(agent.time, 'time', lambda: 9999)
    reports = [_report(observed_at=200), _report(observed_at=100)]
    for order in permutations(reports):
        merged = agent._merge_reports(list(order))
        assert merged['observed_at'] == 100
        assert agent._merge_reports([merged])['observed_at'] == 100


@pytest.mark.parametrize('completed', [0, 1, 3, 4])
@pytest.mark.parametrize('delivered', [False, True])
def test_cycle_coverage_observation_and_delivery(monkeypatch, completed, delivered):
    config = {'profile': ' default, healthcare ', 'token': 'not-in-coverage'}
    monkeypatch.setattr(agent, '_scan_targets', Mock(return_value=['private-a', 'private-b']))
    monkeypatch.setattr(agent, '_device_id', Mock(return_value='test-device'))
    monkeypatch.setenv('SENTINEL_HOSTNAME', 'test-host')
    clock = Mock(return_value=100.9)
    monkeypatch.setattr(agent.time, 'time', clock)
    reports = [_report(_finding('FAIL', 'HIGH'), observed_at=999) for _ in range(completed)]
    original = deepcopy(reports)
    outcomes = iter(reports + [None] * (4 - completed))

    def scan(target, profile):
        assert clock.called
        clock.return_value = 200.9
        return next(outcomes)

    scanner = Mock(side_effect=scan)
    notify = Mock()
    sender = Mock(return_value=delivered)
    monkeypatch.setattr(agent, 'run_scan', scanner)
    monkeypatch.setattr(agent, '_notify_critical_findings', notify)
    monkeypatch.setattr(agent, 'report_to_server', sender)

    assert agent.run_cycle(config) is (delivered if completed else False)
    assert scanner.call_count == 4
    assert reports == original
    if not completed:
        notify.assert_not_called()
        sender.assert_not_called()
        return
    sent = sender.call_args.args[0]
    assert sent['scan_coverage'] == _coverage(4, completed)
    assert sent['observed_at'] == 100
    notify.assert_called_once_with(sent)
    sender.assert_called_once_with(sent, config, 'test-device', 'test-host')
    assert len(sent['findings'][0]['occurrences']) == completed
    assert sent['findings'][0]['occurrences'][0]['target'] in {'private-a', 'private-b'}


def test_evidence_is_not_silently_truncated():
    reports = [_report(_finding('FAIL', evidence=[str(index)]), target=str(index))
               for index in range(1100)]
    merged = agent._merge_reports(reports + reports)
    assert len(merged['findings'][0]['occurrences']) == 1100
    assert merged['summary']['fail'] == 1


def test_single_report_preserves_skips_omitted_from_findings():
    report = _report(_finding(), summary={'skip': 7, 'total_evaluated': 999})
    original = deepcopy(report)
    summary = agent._merge_reports([report])['summary']
    assert summary['skip'] == 7
    assert summary['total_evaluated'] == summary['pass'] == 1
    assert report == original


@pytest.mark.parametrize('skipped', [None, True, False, -1, 1.5, '3', 10001, 10**100])
def test_invalid_summary_skip_is_not_used(skipped):
    merged = agent._merge_reports([_report(summary={'skip': skipped})])
    assert merged['summary']['skip'] == 0
    assert merged['summary']['total_evaluated'] == 0


@pytest.mark.parametrize('skipped', [0, 10000])
def test_summary_skip_bounds_are_inclusive(skipped):
    merged = agent._merge_reports([_report(summary={'skip': skipped})])
    assert merged['summary']['skip'] == skipped
    assert merged['summary']['total_evaluated'] == 0


def test_mixed_skips_are_reported_outcomes_not_distinct_evaluated_checks():
    reports = [
        _report(_finding(), summary={'skip': 3}),
        _report(_finding('FAIL'), _finding('SKIP', check_id='SKIPPED'),
                _finding('SKIP', check_id='SKIPPED'),
                summary={'skip': 999}, profile='healthcare'),
        _report(_finding(), _finding('SKIP', check_id='SKIPPED'),
                summary={'skip': 999}, profile='docker'),
    ]
    original = deepcopy(reports)
    for order in permutations(reports):
        merged = agent._merge_reports(list(order))
        # The two explicit scans each reported a skip, possibly for the same check.
        assert merged['summary'] == {
            'total_evaluated': 1, 'pass': 0, 'warn': 0, 'fail': 1, 'skip': 5,
            'has_critical_fail': False, 'critical_count': 0,
        }
        assert len(merged['findings']) == 2
    assert reports == original


@pytest.mark.parametrize('corrupt', [None, 'status', 'occurrences', 'evaluated', 'coverage'])
def test_early_technical_runtime_verifies_aggregation_without_host_actions(monkeypatch, corrupt):
    import sys

    monkeypatch.setattr(sys, 'argv', ['agent', '--verify-endpoint-technical-runtime',
                                     '--config', '/must-not-read/config.json'])
    forbidden = Mock(side_effect=AssertionError('unexpected host action'))
    monkeypatch.setattr(agent._urlreq, 'build_opener', forbidden)
    for name in ('load_config', '_device_id', '_urlopen', 'run_cycle',
                 '_scan_ai_tool_processes', '_set_process_name'):
        monkeypatch.setattr(agent, name, forbidden)
    original_merge = agent._merge_reports

    def merge(reports):
        result = original_merge(reports)
        if corrupt == 'status':
            result['findings'][0]['status'] = 'PASS'
        elif corrupt == 'occurrences':
            result['findings'][0]['occurrences'] = []
        elif corrupt == 'evaluated':
            result['summary']['total_evaluated'] = 2
        elif corrupt == 'coverage':
            result['scan_coverage']['failed_scans'] = 1
        return result

    merger = Mock(side_effect=merge)
    monkeypatch.setattr(agent, '_merge_reports', merger)
    if corrupt:
        with pytest.raises(SystemExit) as exc:
            agent.main()
        assert exc.value.code == 1
    else:
        agent.main()
    merger.assert_called_once()
    assert [report['findings'][0]['status'] for report in merger.call_args.args[0]] == [
        'PASS', 'FAIL']
    assert agent._urlopen is forbidden
    forbidden.assert_not_called()
