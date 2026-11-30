from pathlib import Path
from unittest.mock import Mock

import pytest

from tests.test_admin_session_status import admin, set_session, ADMIN


REPO = Path(__file__).resolve().parents[1]
SOURCE = (REPO / "admin" / "app.py").read_text()


def test_customer_ids_are_limited_to_safe_container_and_path_components():
    assert '_CUSTOMER_ID_PATTERN = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")' in SOURCE
    assert SOURCE.count("if not _is_valid_customer_id(customer_id):") >= 2
    assert "if not _is_valid_customer_id(cid):" in SOURCE


@pytest.mark.parametrize('customer_id', ['New-tenant', 'NEW-TENANT', 'new_tenant', 'New_Tenant', 'new-tenant-1'])
def test_creation_rejects_uppercase_and_underscore_ids(admin, monkeypatch, customer_id):
    app, client = admin
    monkeypatch.setattr(app, 'PUBLIC_ADMIN_URL', ADMIN)
    lifecycle = Mock(return_value=True)
    monkeypatch.setattr(app, '_lifecycle_request', lifecycle)
    set_session(app, client)
    response = client.post('/customers/add', data={'customer_id': customer_id, 'customer_name': 'New Tenant'},
                           headers={'Origin': ADMIN})
    assert response.status_code == 303
    with app.get_conn() as conn:
        ids = {row[0] for row in conn.execute('SELECT id FROM customers')}
    if customer_id == 'new-tenant-1':
        assert response.headers['location'] == '/customers'
        assert ids == {'tenant', 'new-tenant-1'}
        lifecycle.assert_called_once()
    else:
        assert response.headers['location'] == '/customers?error=invalid_id'
        assert ids == {'tenant'}
        lifecycle.assert_not_called()


def test_shadow_ai_query_passes_customer_id_as_an_argument():
    assert "customer_id = sys.argv[1]" in SOURCE
    assert '""", customer_id,' in SOURCE
    assert "f\"\"\"\nimport sqlite3" not in SOURCE


def test_auth_cookie_can_cover_the_canonical_dashboard_subdomain():
    assert "AUTH_COOKIE_DOMAIN" in SOURCE
    assert "secure=bool(AUTH_COOKIE_DOMAIN)" in SOURCE
