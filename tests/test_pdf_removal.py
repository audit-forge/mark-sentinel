import subprocess
import sys
from pathlib import Path

import pytest

from aibom_generator import generate_aibom_pdf
from eu_ai_act_report import (generate_eu_ai_act_report, generate_eu_ai_act_report_csv,
                              generate_eu_ai_act_report_pdf)
from output.fleet_report import generate_fleet_pdf, generate_mcp_pdf
from output.pdf_report import format_pdf


@pytest.mark.parametrize('export,args', [
    (format_pdf, ([], {}, 'target')),
    (generate_fleet_pdf, ([],)),
    (generate_mcp_pdf, ([],)),
    (generate_eu_ai_act_report_pdf, ([],)),
    (generate_aibom_pdf, ([],)),
])
def test_pdf_entry_points_are_explicitly_unsupported(export, args):
    with pytest.raises(NotImplementedError, match='PDF export is unsupported'):
        export(*args)


def test_cli_rejects_pdf_before_writing_other_formats(tmp_path):
    audit = Path(__file__).resolve().parents[1] / 'audit.py'
    result = subprocess.run(
        [sys.executable, str(audit), '--output', 'json, PDF', '--out-file', str(tmp_path / 'report')],
        capture_output=True, text=True,
    )
    assert result.returncode != 0
    assert 'PDF output is unsupported' in result.stderr
    assert not list(tmp_path.iterdir())


def test_eu_report_keeps_html_and_csv_without_pdf_control():
    html = generate_eu_ai_act_report([], 'Example')
    csv = generate_eu_ai_act_report_csv([], 'Example')
    assert 'Example' in html
    assert 'Save PDF' not in html
    assert b'Article' in csv
