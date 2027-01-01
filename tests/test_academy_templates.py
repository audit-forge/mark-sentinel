from pathlib import Path

from academy import build


ROOT = Path(__file__).resolve().parents[1]


def test_academy_includes_customer_safe_policy_templates():
    page = build(ROOT, 'templates').decode('utf-8')

    assert 'AI Incident Response Plan' in page
    assert 'AI Data Retention Policy' in page
    assert 'AI Asset Inventory' in page
    assert 'AI Runtime Audit Configuration' in page
    assert 'Agent Registry' in page
    assert 'Tenant Isolation' in page
    assert 'MCP Security' in page
    assert 'Customer Lifecycle' in page
    assert 'M. F. Dynamics' not in page


def test_academy_includes_v1_3_0_governance_sections():
    for page in ('agent-registry', 'tenant-isolation', 'mcp-security', 'customer-lifecycle'):
        html = build(ROOT, page).decode('utf-8')
        assert f'<section id="{page}"' in html
        assert 'v1.3.0' in html or 'Agent Registry' in html or 'Tenant Isolation' in html or 'MCP' in html or 'Customer Lifecycle' in html
