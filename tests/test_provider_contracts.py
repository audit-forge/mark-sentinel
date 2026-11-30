"""Offline contracts for external provider names, endpoints, and signatures."""

import importlib
from unittest.mock import MagicMock, patch

import pytest

from checks.runtime import _ai_in_use
from connectors.config_connector import ScanContext


@pytest.mark.parametrize("module_name,class_name,provider,base_url", [
    ("connectors.openai_cost_connector", "OpenAICostConnector", "openai",
     "https://api.openai.com"),
    ("connectors.anthropic_cost_connector", "AnthropicCostConnector", "anthropic",
     "https://api.anthropic.com"),
])
def test_cost_connector_public_names_and_default_hosts(module_name, class_name, provider, base_url):
    connector = getattr(importlib.import_module(module_name), class_name)()
    assert connector.provider == provider
    assert connector.base_url == base_url


def test_claude_messages_request_uses_native_api_contract():
    from connectors.claude_connector import _chat_request

    response = MagicMock()
    response.__enter__.return_value.read.return_value = b'{"content":[{"text":"ok"}]}'
    with patch("urllib.request.urlopen", return_value=response) as urlopen:
        assert _chat_request("test-key", "claude-sonnet-4-6", "system", "hello") == ("ok", "")
    request = urlopen.call_args.args[0]
    assert request.full_url == "https://api.anthropic.com/v1/messages"
    assert request.get_header("Anthropic-version") == "2023-06-01"
    assert request.get_header("X-api-key") == "test-key"


@pytest.mark.parametrize("module_name", ["connectors.dns_connector", "admin.dns_connector"])
@pytest.mark.parametrize("hostname,vendor", [
    ("api.openai.com", "OpenAI"),
    ("api.anthropic.com", "Anthropic"),
    ("openai.azure.com", "Microsoft"),
])
def test_dns_catalog_uses_canonical_hosts(module_name, hostname, vendor):
    catalog = importlib.import_module(module_name)._CATALOG
    assert catalog[hostname]["vendor"] == vendor


@pytest.mark.parametrize("filename,content", [
    ("app.py", "from openai import OpenAI"),
    ("app.py", "import anthropic"),
    ("requirements.txt", "openai==1.68.2\nanthropic==0.50.0"),
    ("config.json", '{"api_key_env": "GOOGLE_API_KEY"}'),
    ("config.json", '{"endpoint": "https://api.anthropic.com"}'),
])
def test_runtime_recognizes_canonical_sdk_and_config_signatures(filename, content):
    ctx = ScanContext(target_dir="/fake/target")
    ctx.files = {filename: content}
    assert _ai_in_use(ctx)
