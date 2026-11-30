"""Offline Marketplace contracts using real SDK clients and service models."""

import socket
from datetime import datetime, timedelta, timezone

import boto3
import pytest
from botocore.exceptions import ClientError
from botocore.stub import Stubber

from admin import aws_marketplace


@pytest.fixture
def marketplace_sdk(monkeypatch, tmp_path):
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "no-config"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "no-credentials"))
    monkeypatch.setenv("AWS_MARKETPLACE_PRODUCT_CODE", "test-product")

    def deny_network(*args, **kwargs):
        raise AssertionError("Marketplace tests must not access the network")

    monkeypatch.setattr(socket.socket, "connect", deny_network)
    monkeypatch.setattr(socket.socket, "connect_ex", deny_network)
    monkeypatch.setattr(socket, "getaddrinfo", deny_network)
    session = boto3.Session(aws_access_key_id="test", aws_secret_access_key="test")
    stubs = []

    def arrange(service, responses=(), error=None):
        def client(service_name, **kwargs):
            # Forward the actual application name: invalid names must fail SDK loading.
            real_client = session.client(service_name, endpoint_url="http://127.0.0.1:1", **kwargs)
            assert service_name == service
            assert kwargs["region_name"] == "us-east-1"
            config = real_client.meta.config
            assert config.retries == {"total_max_attempts": 3, "mode": "adaptive"}
            assert (config.connect_timeout, config.read_timeout) == (5, 15)
            stub = Stubber(real_client)
            for operation, response, params in responses:
                stub.add_response(operation, response, params)
            if error:
                stub.add_client_error(error[0], service_error_code="AccessDeniedException",
                                      http_status_code=403, expected_params=error[1])
            stub.activate()
            stubs.append(stub)
            return real_client

        monkeypatch.setattr(boto3, "client", client)

    yield arrange
    for stub in stubs:
        stub.deactivate()
        stub.assert_no_pending_responses()


@pytest.mark.parametrize("identity,expected_error", [
    ({"ProductCode": "test-product", "CustomerIdentifier": "buyer",
      "CustomerAWSAccountId": "123456789012"}, None),
    ({"ProductCode": "other-product", "CustomerIdentifier": "buyer",
      "CustomerAWSAccountId": "123456789012"}, "product code did not match"),
    ({"ProductCode": "test-product"}, "did not return a customer identity"),
])
def test_resolve_customer_sdk_contract(marketplace_sdk, identity, expected_error, caplog):
    token = "private-registration-token"
    marketplace_sdk("meteringmarketplace", [
        ("resolve_customer", identity, {"RegistrationToken": token}),
    ])
    if expected_error:
        with pytest.raises(ValueError, match=expected_error):
            aws_marketplace.resolve_customer(token)
    else:
        assert aws_marketplace.resolve_customer(token) == {
            "customer_id": "buyer", "account_id": "123456789012", "product_code": "test-product",
        }
    assert token not in caplog.text


@pytest.mark.parametrize("has_active", [False, True])
def test_get_entitlement_sdk_pagination_and_expiry(marketplace_sdk, has_active):
    now = datetime.now(timezone.utc)
    expired = {"ExpirationDate": now - timedelta(days=1)}
    active = [{"ExpirationDate": now + timedelta(days=1)}, {"Dimension": "perpetual"}] if has_active else []
    params = {"ProductCode": "test-product", "Filter": {"CUSTOMER_IDENTIFIER": ["buyer"]}}
    marketplace_sdk("marketplace-entitlement", [
        ("get_entitlements", {"Entitlements": [expired], "NextToken": "page-two"}, params),
        ("get_entitlements", {"Entitlements": active}, {**params, "NextToken": "page-two"}),
    ])
    assert aws_marketplace.get_entitlement("buyer", "test-product") == {
        "active": has_active, "entitlements": active,
    }


@pytest.mark.parametrize("service,operation,params", [
    ("meteringmarketplace", "resolve_customer", {"RegistrationToken": "private-registration-token"}),
    ("marketplace-entitlement", "get_entitlements",
     {"ProductCode": "test-product", "Filter": {"CUSTOMER_IDENTIFIER": ["buyer"]}}),
])
def test_marketplace_sdk_access_denied_fails_closed(marketplace_sdk, service, operation, params, caplog):
    marketplace_sdk(service, error=(operation, params))
    with pytest.raises(ClientError) as error:
        if operation == "resolve_customer":
            aws_marketplace.resolve_customer(params["RegistrationToken"])
        else:
            aws_marketplace.get_entitlement("buyer", "test-product")
    assert error.value.response["Error"]["Code"] == "AccessDeniedException"
    assert "private-registration-token" not in caplog.text
