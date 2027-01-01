import csv
import io

import pytest

import aibom_generator
from eu_ai_act_report import generate_eu_ai_act_report_csv
from output.csv_safety import csv_safe_cell


@pytest.mark.parametrize('value,expected', [
    ('=1+1', "'=1+1"), ('+cmd', "'+cmd"), ('-2', "'-2"),
    ('@cmd', "'@cmd"), ('  =1', "'  =1"), ('\ttext', "'\ttext"),
    (' \x00text', "' \x00text"), ('\u200btext', "'\u200btext"),
    (' normal', ' normal'), ("'=1", "'=1"), ('', ''),
    (-2, -2), (3.5, 3.5), (None, ''),
])
def test_csv_safe_cell(value, expected):
    assert csv_safe_cell(value) == expected


def test_eu_csv_protects_organisation_and_findings():
    devices = [{'_report': {'findings': [{
        'check_id': 'AI-GOV-001', 'status': 'FAIL', 'title': '+danger',
    }]}, 'hostname': '\t=host'}]
    data = generate_eu_ai_act_report_csv(devices, ' =org')
    rows = list(csv.reader(io.StringIO(data.decode('utf-8'))))
    assert rows[0] == ['Organisation', "' =org"]
    assert rows[2] == ['Devices Scanned', '1']
    assert rows[3][1] == '0'
    finding = next(row for row in rows if len(row) == 7 and row[4] == 'AI-GOV-001')
    assert finding[5:] == ["'+danger", "'\t=host"]


def test_aibom_csv_protects_all_output_columns_after_joining(monkeypatch):
    monkeypatch.setattr(aibom_generator, 'generate_aibom_json', lambda *args: {
        'components': [{
            'type': '=type', 'name': '+name', 'version': '-version',
            'supplier': {'name': '@supplier'},
            'properties': [
                {'name': 'arckon:pinned', 'value': '\tpinned'},
                {'name': 'arckon:devices', 'value': ' =device, other'},
                {'name': 'arckon:country', 'value': '\x00country'},
                {'name': 'arckon:origin', 'value': '=origin'},
                {'name': 'arckon:source', 'value': '+source'},
                {'name': 'arckon:risk', 'value': '@risk'},
            ],
        }],
        'vulnerabilities': [{
            'id': '=id', 'severity': '-severity', 'description': '+description',
            'affects': [{'ref': '@host'}, {'ref': '=other'}],
        }],
    })
    data = aibom_generator.generate_aibom_csv([])
    assert data.startswith(b'\xef\xbb\xbf')
    component, risk = list(csv.DictReader(io.StringIO(data.decode('utf-8-sig'))))
    for field in ('component_type', 'name', 'version', 'supplier', 'pinned',
                  'devices', 'country', 'origin', 'source', 'risk'):
        assert component[field].startswith("'")
        assert not component[field].startswith("''")
    assert risk['check_id'] == "'=id"
    assert risk['severity'] == "'-severity"
    assert risk['description'] == "'+description"
    assert risk['affected_device'] == "'@host, =other"


def test_aibom_csv_protects_extracted_untrusted_values():
    devices = [{'hostname': '=host', '_report': {'findings': [{
        'check_id': 'AI-SUPPLY-005', 'status': 'WARN', 'severity': 'HIGH',
        'title': '=finding', 'evidence': ['Models detected: +model (floating)'],
    }]}}]
    rows = list(csv.DictReader(io.StringIO(
        aibom_generator.generate_aibom_csv(devices, shadow_devices=[{
            'service': '@service', 'source': '-source', 'hostname': '=host',
        }]).decode('utf-8-sig'))))
    model = next(row for row in rows if row['name'] == "'+model")
    service = next(row for row in rows if row['name'] == "'@service")
    risk = next(row for row in rows if row['record_type'] == 'risk')
    assert model['devices'] == "'=host"
    assert service['supplier'] == "'@service"
    assert service['source'] == "'-source"
    assert risk['description'] == "'=finding"
