"""
RiskRaven Arckon — Ollama Connector
Connects to a local Ollama instance via its OpenAI-compatible /v1 endpoint.
"""
from connectors.config_connector import ScanContext
from connectors import api_connector

DEFAULT_HOST = "http://localhost:11434"
# Pinned to a specific Ollama checkpoint tag instead of the floating "llama3"
# alias so that local-mode probes cannot silently shift weights when the
# registry repoints the alias. This closes the AI-SUPPLY-005 finding for this
# default. The CLI (audit.py --mode local) and server.py still pass an explicit
# --model, so this value is only the fallback when connect() is called without
# one. See docs/SECURITY_BASELINE_TRIAGE_REMEDIATION.md.
DEFAULT_MODEL = "llama3.1:8b-instruct-q4_K_M"


def connect(host: str = DEFAULT_HOST, model: str = DEFAULT_MODEL, target_dir: str = ".") -> ScanContext:
    """
    Scan target_dir for config issues and run live probes against a local Ollama instance.
    Ollama exposes an OpenAI-compatible API at <host>/v1.
    """
    endpoint = f"{host.rstrip('/')}/v1"
    ctx = api_connector.connect(endpoint=endpoint, api_key="", model=model, target_dir=target_dir)
    ctx.mode = "local"
    return ctx
