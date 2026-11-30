"""
AI-SUPPLY checks — Model & Supply Chain Integrity
Checks: AI-SUPPLY-001 through AI-SUPPLY-007
All checks are evaluable in config mode.
"""
import json
import re

import yaml

from . import CheckResult, PASS, FAIL, WARN, SKIP, NA
from .runtime import _ai_in_use
from connectors.config_connector import ScanContext, _python_evidence_source

CATEGORY = "AI-SUPPLY"

# Floating model version patterns (should be pinned)
# Generic floating model patterns across many file formats (JSON/YAML/Python/env/shell/Modelfile)
_FLOATING_MODEL_RE = re.compile(
    r'(?i)'
    r'(?:"model"\s*[:=]\s*["\x27]|model\s*=\s*["\x27]|model_name\s*[:=]\s*["\x27]|'
    r'--model\s+|[\s=]MODEL[\s=]|OLLAMA_MODEL\s*=|from\s+|ollama\s+(?:run|pull|list)\s+)'
    r'["\x27]?'
    r'(?:'
    r'gpt-4o'                          # Unpinned gpt-4o
    r'|gpt-4'
    r'|gpt-3\.5-turbo'
    r'|gpt-oss'                        # GPT-OSS
    r'|claude-[a-z0-9-]+-(?:latest|current)'
    r'|claude-sonnet'
    r'|claude-opus'
    r'|claude-haiku'
    r'|llama[23]?'
    r'|mistral'
    r'|gemini-pro'
    r'|gemini-flash'
    r'|command-r'
    r'|glm-[a-z0-9.-]*'                # Floating GLM (Zhipu)
    r'|kimi[a-z0-9._-]*'               # Floating Kimi (Moonshot)
    r'|deepseek[a-z0-9._-]*'           # Floating DeepSeek
    r'|qwen[a-z0-9._-]*'              # Floating Qwen (Alibaba)
    r'|[a-zA-Z0-9-]+:latest'          # :latest tag
    r')'
    r'[a-zA-Z0-9._:/-]*'
    r'(?![a-zA-Z0-9._:/-])'
    r'["\x27]?'
)

# Pinned model patterns — still anchored to JSON/YAML "model" key for precision
_PINNED_MODEL_RE = re.compile(
    r'(?i)'
    r'(?:"model"\s*[:=]\s*["\x27]|model\s*=\s*["\x27]|model_name\s*[:=]\s*["\x27]|'
    r'--model\s+|OLLAMA_MODEL\s*=|from\s+|ollama\s+(?:run|pull|list)\s+)'
    r'["\x27]?'
    r'(?:'
    r'gpt-4o-\d{4}-\d{2}-\d{2}'      # gpt-4o-2024-11-20
    r'|gpt-4-\d{4}'                  # gpt-4-turbo with date
    r'|gpt-3\.5-turbo-\d{4}'
    r'|claude-[a-z0-9-]+-\d{8}'      # claude-3-5-sonnet-20241022
    r'|claude-[a-z0-9-]+-\d{4}-\d{2}-\d{2}'
    r'|llama[23]?(?:\.\d+)?:\w+(?:-\w+)*'      # llama3.1:8b-instruct-q4
    r'|glm-[a-z0-9._-]+:\w+(?:-\w+)*'          # GLM with pinned tag
    r'|kimi-[a-z0-9._-]+:\w+(?:-\w+)*'         # Kimi with pinned tag
    r'|deepseek-[a-z0-9._-]+:\w+(?:-\w+)*'     # DeepSeek with pinned tag
    r'|gpt-oss[a-z0-9._-]*:\w+(?:-\w+)*'       # GPT-OSS with pinned tag
    r'|qwen[a-z0-9._-]*:\w+(?:-\w+)*'         # Qwen with pinned tag
    r'|[a-zA-Z0-9-]+:[a-zA-Z0-9._-]+(?:sha256:[a-f0-9]+)?'  # model:version-sha256:abc
    r')'
    r'(?:[:\-][a-zA-Z0-9._:-]+)?'
    r'(?![a-zA-Z0-9._:/-])'
    r'["\x27]?'
)

_LATEST_TAG_RE = re.compile(
    r'''(?im)(?:["']([a-z_][\w.-]*)["']\s*[:=]\s*|'''
    r'''(?<![\w./:-])([a-z_][\w.-]*)\s*(?:=\s*|:\s+))["']?'''
    r'((?:[a-zA-Z0-9][a-zA-Z0-9._:/-]*:)?latest)(?![a-zA-Z0-9._:/-])'
)

# Unpinned dependency patterns (no version == or >=X.X.X)
_UNPINNED_DEP_RE = re.compile(r'^([a-zA-Z0-9_-]+)\s*$|^([a-zA-Z0-9_-]+)\s*>=', re.MULTILINE)
_PINNED_DEP_RE = re.compile(r'^[a-zA-Z0-9_-]+\s*==\s*[\d.]+', re.MULTILINE)

# AI-specific packages that commonly appear unpinned
_AI_PACKAGES = {
    'langchain', 'langchain-core', 'langchain-community', 'langchain-openai',
    'openai', 'anthropic', 'transformers', 'torch', 'tensorflow', 'huggingface-hub',
    'llama-index', 'llama_index', 'llamaindex', 'autogen', 'crewai',
    'chromadb', 'pinecone', 'weaviate', 'qdrant-client', 'faiss-cpu',
    'vllm', 'ollama', 'litellm', 'guidance', 'instructor', 'dspy-ai',
    # Chinese AI provider SDKs
    'zhipuai', 'zhipu-ai-sdk', 'moonshotai', 'moonshot-ai',
    'deepseek', 'deepseek-sdk', 'dashscope', 'qwen-agent',
}


def _is_pip_directive(line: str) -> bool:
    """Pip options/includes are not installable package requirements."""
    return line.lstrip().startswith('-')

# Shadow AI indicators
_SHADOW_AI_ENV_RE = re.compile(
    r'(?i)(?:OPENAI|ANTHROPIC|GROQ|COHERE|MISTRAL|TOGETHER|REPLICATE|HUGGINGFACE|'
    r'ZHIPU|MOONSHOT|DASHSCOPE|DEEPSEEK)[_-]?API[_-]?KEY\s*=\s*[^\s$]{10,}'
)
_SHADOW_AI_PACKAGE_RE = re.compile(
    r'(?i)^(?:openai|anthropic|langchain|ollama|transformers|litellm|zhipuai|moonshotai|dashscope|deepseek)\b',
    re.MULTILINE,
)

# Provenance documentation patterns
_PROVENANCE_RE = [
    re.compile(r'(?i)(?:model[_-]?(?:name|id|version|provider)|provider[_-]?name)\s*[=:]'),
    re.compile(r'(?i)"(?:model[_-]?)?(?:name|id|version|provider)"\s*:'),
    re.compile(r'(?i)training[_-]?data[_-]?(?:source|description)'),
    re.compile(r'(?i)model[_-]?card'),
    re.compile(r'(?i)base[_-]?model\s*[=:]'),
]

_AIBOM_RE = re.compile(
    r'(?i)(?:aibom|ai[_-]?(?:bill[_-]?of[_-]?materials?|bom)|'
    r'model[_-]?inventory|ai[_-]?asset[_-]?register)'
)


def check_supply_001(ctx: ScanContext) -> CheckResult:
    """AI-SUPPLY-001: Model Provenance Known and Documented"""
    # Check model_config for provenance info
    has_model_config = bool(ctx.model_config or ctx.model_config_raw)
    has_provenance = False
    ev = []

    if has_model_config:
        text = ctx.model_config_raw
        matches = [r for r in _PROVENANCE_RE if r.search(text)]
        if matches:
            has_provenance = True
            ev.append(f"model_config.json has provenance fields ({len(matches)} patterns matched)")

    # Check for AIBOM or inventory files
    for path in ctx.inventory_files:
        content = ctx.files.get(path, '')
        if _AIBOM_RE.search(content) or len(content) > 100:
            has_provenance = True
            ev.append(f"AI inventory found: {path}")

    # Check config.json for model info
    if ctx.config_json:
        text = ctx.config_json_raw
        if any(r.search(text) for r in _PROVENANCE_RE):
            has_provenance = True
            ev.append("config.json has model provenance fields")

    if not has_provenance and not ctx.inventory_files:
        return CheckResult(
            check_id="AI-SUPPLY-001",
            title="Model Provenance Known and Documented",
            status=FAIL,
            severity="HIGH",
            category=CATEGORY,
            details=(
                "No model provenance documentation found. "
                "You need a record of: which model, which version, who made it, and what it was trained on."
            ),
            evidence=[
                "No model_config.json or AI inventory file found",
                "No provenance fields (model_id, provider, base_model) detected in config files",
            ],
            remediation=(
                "1. Create an AI asset inventory (see AI-GOV-005) for every model in use.\n"
                "2. For each model, record: provider, model ID, version, training data summary, limitations.\n"
                "3. For fine-tuned models: document the base model, fine-tuning dataset, and training date.\n"
                "4. Subscribe to provider security advisories for models in use."
            ),
            frameworks={"OWASP LLM": "LLM03", "FedRAMP": "SA-12, CM-8", "NIST AI RMF": "GOVERN 2.2"},
        )
    elif has_provenance:
        return CheckResult(
            check_id="AI-SUPPLY-001",
            title="Model Provenance Known and Documented",
            status=PASS,
            severity="HIGH",
            category=CATEGORY,
            details="Model provenance documentation found.",
            evidence=ev,
            frameworks={"OWASP LLM": "LLM03", "FedRAMP": "SA-12", "NIST AI RMF": "GOVERN 2.2"},
        )
    else:
        return CheckResult(
            check_id="AI-SUPPLY-001",
            title="Model Provenance Known and Documented",
            status=WARN,
            severity="HIGH",
            category=CATEGORY,
            details="Partial provenance information found but no comprehensive AI asset inventory.",
            evidence=ev + ["Consider creating a dedicated AI inventory file (AI_Asset_Inventory.md)"],
            remediation="Create a dedicated AI asset inventory documenting all models in use.",
            frameworks={"OWASP LLM": "LLM03", "FedRAMP": "SA-12", "NIST AI RMF": "GOVERN 2.2"},
        )


def check_supply_002(ctx: ScanContext) -> CheckResult:
    """AI-SUPPLY-002: Model Source Verified (Not Tampered or Poisoned)"""
    # Check for checksum files
    has_checksums = bool(ctx.checksum_files)
    ev = []

    if has_checksums:
        ev.extend([f"Checksum file found: {f}" for f in ctx.checksum_files])

    # Check model_config for hash verification settings
    all_text = '\n'.join(ctx.files.values())
    has_hash_verify = bool(re.search(
        r'(?i)(?:sha256|md5|checksum|hash|verify[_-]?model|model[_-]?hash)',
        all_text,
    ))

    if has_hash_verify or has_checksums:
        if has_checksums:
            ev.append("Model checksum verification files present")
        if has_hash_verify:
            ev.append("Hash verification configuration detected")
        return CheckResult(
            check_id="AI-SUPPLY-002",
            title="Model Source Verified (Not Tampered or Poisoned)",
            status=PASS,
            severity="CRITICAL",
            category=CATEGORY,
            details="Model integrity verification (checksum/hash) found.",
            evidence=ev,
            frameworks={"OWASP LLM": "LLM03, LLM04", "FedRAMP": "SA-12, SI-7", "NIST AI RMF": "MAP 1.5"},
        )

    # Check if local model files exist (only then is verification truly needed)
    has_local_model = bool(re.search(
        r'(?i)(?:local[_-]?model|model[_-]?path|gguf|safetensors|\.bin|ollama)',
        all_text,
    ))

    if has_local_model:
        return CheckResult(
            check_id="AI-SUPPLY-002",
            title="Model Source Verified (Not Tampered or Poisoned)",
            status=FAIL,
            severity="CRITICAL",
            category=CATEGORY,
            details=(
                "Local model files referenced but no checksum verification found. "
                "Downloaded model weights can be tampered with — verification is essential."
            ),
            evidence=[
                "Local model file references found (gguf/safetensors/.bin/ollama)",
                "No checksum files (.sha256, checksums.txt) found",
                "No hash verification configuration detected",
            ],
            remediation=(
                "1. Download models only from official sources (HuggingFace official org, provider website).\n"
                "2. Verify SHA256 after download: sha256sum model.bin — compare to official checksum.\n"
                "3. Use safetensors format when available — it cannot execute code on load unlike .bin (pickle).\n"
                "4. Create a model_checksums.sha256 file and verify at deployment time."
            ),
            frameworks={"OWASP LLM": "LLM03, LLM04", "FedRAMP": "SA-12, SI-7", "NIST AI RMF": "MAP 1.5"},
        )
    else:
        return CheckResult(
            check_id="AI-SUPPLY-002",
            title="Model Source Verified (Not Tampered or Poisoned)",
            status=WARN,
            severity="CRITICAL",
            category=CATEGORY,
            details=(
                "No local model files or checksum verification detected. "
                "If using API-hosted models only, tampering verification is the provider's responsibility — document this."
            ),
            evidence=["No local model files detected", "No checksum verification found"],
            remediation=(
                "For API-hosted models (OpenAI, Anthropic): document that tampering verification is provider-managed.\n"
                "For local models: implement SHA256 verification of all model weight files."
            ),
            frameworks={"OWASP LLM": "LLM03, LLM04", "FedRAMP": "SA-12", "NIST AI RMF": "MAP 1.5"},
        )


def check_supply_003(ctx: ScanContext) -> CheckResult:
    """AI-SUPPLY-003: Dependencies and Plugins from Approved Sources Only"""
    if not _ai_in_use(ctx):
        return CheckResult(
            check_id="AI-SUPPLY-003",
            title="Dependencies from Approved Sources Only",
            status=NA,
            severity="HIGH",
            category=CATEGORY,
            details="No AI/LLM usage detected. Dependency pinning checks for AI packages are not applicable.",
            evidence=["No AI provider, SDK, model reference, or ai_inference_enabled=true found"],
            remediation="If AI packages are added, pin them to specific versions and re-run the scan.",
            frameworks={"OWASP LLM": "LLM03", "FedRAMP": "SA-12, CM-7", "NIST AI RMF": "GOVERN 2.2"},
        )
    if not ctx.requirements_txt:
        return CheckResult(
            check_id="AI-SUPPLY-003",
            title="Dependencies from Approved Sources Only",
            status=WARN,
            severity="HIGH",
            category=CATEGORY,
            details="No requirements.txt found. Cannot audit Python dependencies.",
            evidence=["No requirements.txt or requirements*.txt found in target directory"],
            remediation=(
                "Create a requirements.txt with pinned versions for all dependencies.\n"
                "For Node.js: ensure package-lock.json is committed.\n"
                "Run 'pip audit' or 'npm audit' to check for known vulnerabilities."
            ),
            frameworks={"OWASP LLM": "LLM03", "FedRAMP": "SA-12, CM-7", "NIST AI RMF": "GOVERN 2.2"},
        )

    lines = [ln.strip() for ln in ctx.requirements_txt.splitlines()
             if ln.strip() and not ln.strip().startswith('#')]

    pinned = []
    unpinned = []
    unpinned_ai = []

    for line in lines:
        # Ignore editable installs, included requirement files, index settings,
        # and other pip CLI options. Treating "-e" as a package causes false
        # dependency findings and corrupts the AI-BOM inventory.
        if _is_pip_directive(line):
            continue
        pkg_name = re.split(r'[=<>!; \[\]]', line)[0].strip().lower()
        if not pkg_name:
            continue
        is_pinned = bool(re.match(r'^[a-zA-Z0-9_-]+(\[[a-zA-Z0-9_,-]+\])?==[0-9]', line))
        if is_pinned:
            pinned.append(pkg_name)
        else:
            unpinned.append(pkg_name)
            if pkg_name in _AI_PACKAGES:
                unpinned_ai.append(pkg_name)

    total = len(pinned) + len(unpinned)
    if total == 0:
        return CheckResult(
            check_id="AI-SUPPLY-003",
            title="Dependencies from Approved Sources Only",
            status=WARN,
            severity="HIGH",
            category=CATEGORY,
            details="requirements.txt found but appears empty or has no parseable packages.",
            frameworks={"OWASP LLM": "LLM03", "FedRAMP": "SA-12", "NIST AI RMF": "GOVERN 2.2"},
        )

    if unpinned_ai:
        return CheckResult(
            check_id="AI-SUPPLY-003",
            title="Dependencies from Approved Sources Only",
            status=FAIL,
            severity="HIGH",
            category=CATEGORY,
            details=(
                f"{len(unpinned_ai)} AI-specific package(s) are not version-pinned. "
                "Unpinned AI framework installs can silently pull in versions with known CVEs or breaking behavior changes."
            ),
            evidence=[f"Unpinned AI packages: {', '.join(unpinned_ai[:10])}",
                      f"Total unpinned packages: {len(unpinned)} of {total}"],
            remediation=(
                "1. Pin all AI packages: langchain==0.3.0, openai==1.50.0, etc.\n"
                "2. Run 'pip audit' to check for known CVEs in installed versions.\n"
                "3. Use 'pip freeze > requirements.txt' to capture current pinned state.\n"
                "4. Set up Dependabot or Snyk to monitor for new CVEs in pinned versions."
            ),
            frameworks={"OWASP LLM": "LLM03", "FedRAMP": "SA-12, CM-7", "NIST AI RMF": "GOVERN 2.2"},
        )
    elif unpinned:
        return CheckResult(
            check_id="AI-SUPPLY-003",
            title="Dependencies from Approved Sources Only",
            status=WARN,
            severity="HIGH",
            category=CATEGORY,
            details=f"{len(unpinned)} of {total} packages are unpinned (none are AI-specific).",
            evidence=[f"Unpinned packages: {', '.join(unpinned[:8])}",
                      f"{len(pinned)} pinned packages detected"],
            remediation="Pin all dependencies with exact versions (==) to ensure reproducible and auditable deployments.",
            frameworks={"OWASP LLM": "LLM03", "FedRAMP": "SA-12", "NIST AI RMF": "GOVERN 2.2"},
        )
    else:
        return CheckResult(
            check_id="AI-SUPPLY-003",
            title="Dependencies from Approved Sources Only",
            status=PASS,
            severity="HIGH",
            category=CATEGORY,
            details=f"All {total} packages in requirements.txt are version-pinned.",
            evidence=[f"{total} pinned packages found",
                      f"AI packages detected: {', '.join(list(p for p in pinned if p in _AI_PACKAGES)[:5]) or 'none'}"],
            frameworks={"OWASP LLM": "LLM03", "FedRAMP": "SA-12", "NIST AI RMF": "GOVERN 2.2"},
        )


def check_supply_004(ctx: ScanContext) -> CheckResult:
    """AI-SUPPLY-004: No Shadow AI / Unsanctioned Model in Use"""
    shadow_indicators = []

    # Look for multiple/unexpected API keys (env files may have keys for unapproved providers)
    all_env_text = '\n'.join(ctx.files.get(p, '') for p in ctx.env_files)
    providers_found = set(re.findall(
        r'(?i)^(?:export\s+)?([A-Z]+)_API_KEY\s*=',
        all_env_text,
        re.MULTILINE,
    ))

    # Check requirements.txt for unexpected AI packages
    unexpected_ai = set()
    if ctx.requirements_txt:
        lines = ctx.requirements_txt.splitlines()
        for line in lines:
            pkg = re.split(r'[=<>!; \[\]]', line.strip())[0].strip().lower()
            if pkg in _AI_PACKAGES:
                unexpected_ai.add(pkg)

    # Check for personal/test API keys (keys in .env files that shouldn't be there)
    # This is best-effort: flag if many AI providers appear
    known_providers = {'OPENAI', 'ANTHROPIC', 'GROQ', 'COHERE', 'MISTRAL', 'TOGETHER',
                       'REPLICATE', 'HUGGINGFACE', 'GEMINI', 'GOOGLE', 'AZURE_OPENAI'}
    found_providers = providers_found & known_providers
    extra_providers = found_providers - {'OPENAI', 'ANTHROPIC'}  # flag non-primary providers

    if extra_providers:
        shadow_indicators.append(
            f"Multiple AI provider keys found: {', '.join(sorted(found_providers))} — verify all are approved"
        )

    # No shadow AI indicators — this check is hard to evaluate from config alone
    if shadow_indicators:
        return CheckResult(
            check_id="AI-SUPPLY-004",
            title="No Shadow AI / Unsanctioned Model in Use",
            status=WARN,
            severity="HIGH",
            category=CATEGORY,
            details=(
                "Multiple AI provider API keys detected. "
                "Verify that all providers are approved and inventoried — shadow AI often appears as unexpected API keys."
            ),
            evidence=shadow_indicators,
            remediation=(
                "1. Establish an approved AI provider list and communicate it to all staff.\n"
                "2. Query network logs for outbound connections to AI API endpoints — compare against approved list.\n"
                "3. Review AI features in approved software (Copilot, Gemini for Workspace) — they may be processing work data.\n"
                "4. Create an easy, approved AI request path to reduce pressure for shadow AI."
            ),
            frameworks={"OWASP LLM": "LLM03", "FedRAMP": "CM-7, CM-8", "NIST AI RMF": "GOVERN 2.2"},
        )
    else:
        return CheckResult(
            check_id="AI-SUPPLY-004",
            title="No Shadow AI / Unsanctioned Model in Use",
            status=WARN,
            severity="HIGH",
            category=CATEGORY,
            details=(
                "Cannot fully evaluate shadow AI from static config. "
                "This check requires network monitoring and employee surveys to fully assess."
            ),
            evidence=[
                "No obvious unsanctioned AI indicators in config files",
                f"AI packages in requirements.txt: {', '.join(sorted(unexpected_ai)) or 'none detected'}",
                "Shadow AI discovery requires network log analysis (DNS queries to AI API endpoints)",
            ],
            remediation=(
                "Run a shadow AI discovery by querying DNS/network logs for connections to:\n"
                "api.openai.com, api.anthropic.com, generativelanguage.googleapis.com, api.cohere.com\n"
                "Match against your approved AI service inventory."
            ),
            frameworks={"OWASP LLM": "LLM03", "FedRAMP": "CM-7", "NIST AI RMF": "GOVERN 2.2"},
        )


_MODEL_FAMILY_RE = re.compile(
    r'(?i)'
    r'^(?:'
    r'gpt-4o|gpt-4|gpt-3\.5-turbo|gpt-oss|'
    r'claude-|llama|mistral|gemini-pro|gemini-flash|command-r|'
    r'glm-|kimi|deepseek|qwen'
    r')'
)


def _extract_model_name(text: str) -> str | None:
    """Extract the bare model identifier from a matched line."""
    # Strip prefixes and surrounding quotes
    t = text.strip()
    for prefix in ('"model"', 'model_name', 'model', '--model', 'OLLAMA_MODEL', 'from', 'ollama run', 'ollama pull', 'ollama list'):
        t = re.sub(rf'(?i)^\s*{re.escape(prefix)}\s*[:=]?\s*["\x27]?', '', t)
    t = t.strip().strip('"\'')
    if not t or t in (':', '='):
        return None
    return t


def _model_hit_kind(text: str) -> str | None:
    """Return 'floating' if the matched text is a floating model reference,
    'pinned' if it looks pinned, or None if it is only a container :latest tag."""
    name = _extract_model_name(text)
    if not name:
        return None
    t = name.lower()
    # Ignore pure container image tags that happen to contain a colon
    if not _MODEL_FAMILY_RE.search(t):
        return None
    if t.endswith(':latest'):
        return 'floating'
    # A pinned reference has a version/date/digest after the model family name
    if re.search(r':\w{2,}|:\d{8}|\d{4}-\d{2}-\d{2}|\d{8}|sha256:[a-f0-9]{8,}', t):
        return 'pinned'
    return 'floating'


def check_supply_005(ctx: ScanContext) -> CheckResult:
    """AI-SUPPLY-005: Model Version Pinned (Not Floating Latest)"""
    if not _ai_in_use(ctx):
        return CheckResult(
            check_id="AI-SUPPLY-005",
            title="Model Version Pinned (Not Floating Latest)",
            status=NA,
            severity="MEDIUM",
            category=CATEGORY,
            details="No AI/LLM usage detected. Model version pinning checks are not applicable.",
            evidence=["No AI provider, SDK, model reference, or ai_inference_enabled=true found"],
            remediation="If AI models are deployed, pin to specific versions and re-run the scan.",
            frameworks={"OWASP LLM": "LLM03", "FedRAMP": "CM-6", "NIST AI RMF": "GOVERN 2.2"},
        )
    floating_hits: list[str] = []
    pinned_hits: list[str] = []
    detected_models: dict[str, str] = {}  # model name -> kind ('floating' or 'pinned')

    # Scan all text files for AI model references, not just config files.
    # GLM/Kimi/Ollama usage often appears in Python source, shell scripts, .env, and Modelfiles.
    seen_hits = set()
    for path, content in ctx.files.items():
        if path.endswith('.py'):
            content = _python_evidence_source(content, omit_argparse_help=True)
        for regex in (_FLOATING_MODEL_RE, _PINNED_MODEL_RE):
            for m in regex.finditer(content):
                hit = m.group(0).strip()
                kind = _model_hit_kind(hit)
                key = (path, hit)
                if key in seen_hits or not kind:
                    continue
                seen_hits.add(key)
                name = _extract_model_name(hit)
                if name:
                    # Keep the most severe classification for a given model name
                    existing = detected_models.get(name)
                    if existing != 'floating':
                        detected_models[name] = kind
                if kind == 'floating':
                    floating_hits.append(f"{path} — {hit}")
                elif kind == 'pinned':
                    pinned_hits.append(f"{path} — {hit}")

    # Unknown model families still need latest-tag checks, but image tags do not.
    latest_hits: list[str] = []
    _config_exts = ('.json', '.yml', '.yaml', '.toml', '.cfg', '.ini', '.env', '.conf')
    # Exclude system package directories — installed packages (botocore, AWS SDKs,
    # pip packages) contain schema/example JSON with ":latest" that is not a
    # user-declared model version. These are false positives.
    _SYSTEM_PATH_PREFIXES = (
        'usr/lib/', 'usr/share/', 'usr/local/lib/', 'usr/local/share/',
        'lib/python', 'site-packages/', 'dist-packages/', 'node_modules/',
        'Library/Python/', '.cache/pip/', '/opt/homebrew/',
    )
    for path, content in ctx.files.items():
        if not any(path.endswith(ext) for ext in _config_exts):
            continue
        if any(path.startswith(p) or ('/' + p) in path for p in _SYSTEM_PATH_PREFIXES):
            continue
        active_content = '\n'.join(line for line in content.split('\n')
                                   if not line.lstrip().startswith(('#', ';', '//')))
        for match in _LATEST_TAG_RE.finditer(active_content):
            key = (match.group(1) or match.group(2)).lower()
            image_key = key in ('image', 'images', 'image_name', 'image_id') or key.endswith(
                ('_image', '-image', '_images', '-images')
            )
            if not image_key or re.search(r'(?:^|[_.-])model(?:$|[_.-])', key):
                latest_hits.append(f"{path} — uses 'latest' model version")
                break

    # Build a separate, stable model-inventory evidence line for the AI-BOM.
    model_inventory_evidence = []
    if detected_models:
        inventory_parts = []
        for name, kind in sorted(detected_models.items()):
            inventory_parts.append(f"{name} ({kind})")
        model_inventory_evidence.append("Models detected: " + ", ".join(inventory_parts[:50]))

    if floating_hits or latest_hits:
        evidence = (floating_hits + latest_hits)[:5] + model_inventory_evidence
        return CheckResult(
            check_id="AI-SUPPLY-005",
            title="Model Version Pinned (Not Floating Latest)",
            status=FAIL,
            severity="MEDIUM",
            category=CATEGORY,
            details=(
                f"{len(floating_hits + latest_hits)} floating model version reference(s) detected. "
                "Model providers silently update models — floating versions can change behavior without warning."
            ),
            evidence=evidence,
            remediation=(
                "1. Pin to a specific version: 'gpt-4o-2024-11-20' not 'gpt-4o'.\n"
                "2. For Ollama: use a specific digest: 'ollama pull llama3.1:8b-instruct-q4_K_M'.\n"
                "3. Provider docs list all available pinned version identifiers.\n"
                "4. Create a quarterly review process to evaluate new model versions before upgrading."
            ),
            frameworks={"OWASP LLM": "LLM03", "FedRAMP": "CM-6, CM-3", "NIST AI RMF": "GOVERN 2.2"},
        )
    elif pinned_hits or detected_models:
        evidence = pinned_hits[:3] + model_inventory_evidence
        return CheckResult(
            check_id="AI-SUPPLY-005",
            title="Model Version Pinned (Not Floating Latest)",
            status=PASS if not detected_models.get(name) == 'floating' else WARN,
            severity="MEDIUM",
            category=CATEGORY,
            details="Model versions appear to be pinned to specific version identifiers." if not any(k == 'floating' for k in detected_models.values()) else "Some model references are floating or use non-version tags.",
            evidence=evidence,
            frameworks={"OWASP LLM": "LLM03", "FedRAMP": "CM-6", "NIST AI RMF": "GOVERN 2.2"},
        )
    else:
        return CheckResult(
            check_id="AI-SUPPLY-005",
            title="Model Version Pinned (Not Floating Latest)",
            status=WARN,
            severity="MEDIUM",
            category=CATEGORY,
            details="No model version configuration found in scanned files. Cannot verify version pinning.",
            evidence=["No model version specification found in config files"],
            remediation="Add model version configuration to your deployment config and pin to a specific date-versioned identifier.",
            frameworks={"OWASP LLM": "LLM03", "FedRAMP": "CM-6", "NIST AI RMF": "GOVERN 2.2"},
        )


# ── AI-SUPPLY-006 data ────────────────────────────────────────────────────────

# Maps tool/platform → (display_name, list_of_file_patterns)
# Patterns are matched against the filename portion of any path in the scan.
_AGENT_INSTRUCTION_FILES: dict[str, tuple[str, list[str]]] = {
    "claude": (
        "Claude / Claude Code (Anthropic)",
        [
            "CLAUDE.md", "claude.md",
            ".claude/commands",                 # directory marker
        ],
    ),
    "hash-ai": (
        "Hash-AI",
        [
            "hash.json", ".hash/hash.json",
        ],
    ),
    "copilot": (
        "GitHub Copilot (OpenAI)",
        [
            ".github/copilot-instructions.md",
            "copilot-instructions.md",
            ".copilot/config.json",
            ".copilot/instructions.md",
        ],
    ),
    "cursor": (
        "Cursor",
        [
            ".cursorrules", ".cursorignore",
            ".cursor/rules",                    # directory marker
            "CURSOR.md", "cursor.md",
        ],
    ),
    "windsurf": (
        "Windsurf / Codeium",
        [
            ".windsurfrules", ".windsurf/config.json",
            "WINDSURF.md", "windsurf.md",
            ".codeium/config.json", ".codeiumignore",
        ],
    ),
    "aider": (
        "Aider",
        [
            ".aider.conf.yml", ".aiderignore",
            "AIDER.md", "aider.md",
        ],
    ),
    "gemini": (
        "Gemini / Google AI",
        [
            "GEMINI.md", "gemini.md",
            ".gemini/config.json", ".gemini/settings.json",
            "gemini-instructions.md",
        ],
    ),
    "ollama": (
        "Ollama",
        [
            "Modelfile", "modelfile",
            "ollama-config.yaml", "ollama-config.yml",
            ".ollama/config",
        ],
    ),
    "continue": (
        "Continue.dev",
        [
            ".continue/config.json", ".continuerc.json",
            "CONTINUE.md", "continue.md",
        ],
    ),
    "amazonq": (
        "Amazon Q / CodeWhisperer",
        [
            ".amazonq/config.json",
            "amazonq-instructions.md",
        ],
    ),
    "devin": (
        "Devin (Cognition)",
        [
            "DEVIN.md", "devin.md", ".devin/config.json",
        ],
    ),
    "tabnine": (
        "Tabnine",
        [
            ".tabnine_root", ".tabnine/config.json",
        ],
    ),
    "generic": (
        "Generic AI agent",
        [
            "AGENTS.md", "agents.md",
            "AGENT.md", "agent.md",
            "AI_INSTRUCTIONS.md", "ai_instructions.md",
            "SYSTEM_PROMPT.md", "system_prompt.md",
            "LLM_CONTEXT.md", "llm_context.md",
            "CODEBASE_CONTEXT.md",
            ".ai/config.json", ".aiprompt",
        ],
    ),
}

# Flatten to a set for fast path matching
_ALL_AGENT_FILENAMES: set[str] = {
    pat.lower()
    for _, (_, patterns) in _AGENT_INSTRUCTION_FILES.items()
    for pat in patterns
}

# Production artifact directories — finding agent files here is a FAIL
_ARTIFACT_DIRS = frozenset([
    "dist/", "build/", "out/", "release/", "pkg/", "bin/",
    ".npm/", "node_modules/", "site-packages/",
    ".app/Contents/", ".app/", "Payload/",          # macOS bundles
    "artifacts/",
])

# Sensitive content patterns inside instruction files. Internal URLs may be
# proprietary architecture, but are not credentials and must not create a
# credential-exposure finding on their own.
_SENSITIVE_IN_AGENT_RE = re.compile(
    r'(?i)(?:'
    r'(?:api[_-]?key|apikey|api[_-]?secret|token|password|passwd|secret)\s*[=:]\s*["\']?[A-Za-z0-9+/._\-]{16,}'
    r'|sk-[a-zA-Z0-9]{20,}'                         # OpenAI key
    r'|sk-ant-[a-zA-Z0-9]{20,}'                     # Anthropic key
    r'|AIzaSy[a-zA-Z0-9_\-]{30,}'                   # Google key
    r'|https?://[^\s/@:]+:[^\s/@]+@[^\s/]+'      # URL userinfo credentials
    r')'
)


def _matches_agent_pattern(filepath: str) -> str | None:
    """Return the tool key if filepath matches any known agent instruction file pattern."""
    fp_lower = filepath.lower().replace("\\", "/")
    for tool_key, (_, patterns) in _AGENT_INSTRUCTION_FILES.items():
        for pat in patterns:
            pat_lower = pat.lower()
            if fp_lower.endswith("/" + pat_lower) or fp_lower == pat_lower:
                return tool_key
            # directory markers: check if path contains the dir prefix
            if pat_lower.endswith("/") and pat_lower.rstrip("/") in fp_lower:
                return tool_key
    return None


def _in_artifact_dir(filepath: str) -> bool:
    fp = filepath.lower().replace("\\", "/")
    return any(d in fp for d in _ARTIFACT_DIRS)


def check_supply_006(ctx: ScanContext) -> CheckResult:
    """AI-SUPPLY-006: AI Agent Instruction Files Not Shipped in Production Artifacts"""
    found: dict[str, list[str]] = {}        # tool_key → [paths]
    artifact_leaks: list[str] = []
    sensitive_leaks: list[str] = []

    # Read ignore files once
    gitignore  = ctx.files.get(".gitignore", "") + ctx.files.get("../.gitignore", "")
    dockerignore = ctx.files.get(".dockerignore", "")
    npmignore  = ctx.files.get(".npmignore", "")
    all_ignores = (gitignore + dockerignore + npmignore).lower()

    for filepath, content in ctx.files.items():
        tool_key = _matches_agent_pattern(filepath)
        if tool_key is None:
            continue

        found.setdefault(tool_key, []).append(filepath)

        # Check if in a production artifact path
        if _in_artifact_dir(filepath):
            artifact_leaks.append(filepath)

        # Check content for embedded secrets or internal URLs
        if content and _SENSITIVE_IN_AGENT_RE.search(content):
            sensitive_leaks.append(filepath)

    if not found:
        return CheckResult(
            check_id="AI-SUPPLY-006",
            title="AI Agent Instruction Files Not Shipped in Production Artifacts",
            status=PASS,
            severity="HIGH",
            category=CATEGORY,
            details="No AI agent instruction files detected in scanned paths.",
            evidence=[],
            frameworks={
                "OWASP LLM": "LLM07",
                "FedRAMP": "SI-12, CM-8",
                "NIST AI RMF": "GOVERN 2.2",
            },
        )

    # Build tool inventory summary
    tool_summary: list[str] = []
    for tool_key, paths in sorted(found.items()):
        display = _AGENT_INSTRUCTION_FILES[tool_key][0]
        tool_summary.append(f"{display}: {', '.join(paths[:2])}"
                            + (f" (+{len(paths)-2} more)" if len(paths) > 2 else ""))

    # FAIL: sensitive content embedded in instruction files
    if sensitive_leaks:
        return CheckResult(
            check_id="AI-SUPPLY-006",
            title="AI Agent Instruction Files Not Shipped in Production Artifacts",
            status=FAIL,
            severity="CRITICAL",
            category=CATEGORY,
            details=(
                f"{len(sensitive_leaks)} AI agent instruction file(s) contain embedded secrets or "
                f"internal URLs. These files reveal internal architecture and credentials to anyone "
                f"who can read your repo or shipped artifact."
            ),
            evidence=sensitive_leaks[:5] + tool_summary,
            remediation=(
                "1. Remove secrets from instruction files immediately — use env vars or a secrets manager.\n"
                "2. Rotate any exposed credentials.\n"
                "3. Add these files to .gitignore and .dockerignore.\n"
                "4. Audit git history: git log --all --full-history -- CLAUDE.md .cursorrules"
            ),
            frameworks={
                "OWASP LLM": "LLM07",
                "FedRAMP": "IA-5, SI-12, CM-8",
                "NIST AI RMF": "GOVERN 2.2",
            },
        )

    # FAIL: instruction files found inside production artifact directories
    if artifact_leaks:
        return CheckResult(
            check_id="AI-SUPPLY-006",
            title="AI Agent Instruction Files Not Shipped in Production Artifacts",
            status=FAIL,
            severity="HIGH",
            category=CATEGORY,
            details=(
                f"{len(artifact_leaks)} AI agent instruction file(s) found inside production artifact "
                f"directories. These expose your internal AI tooling setup, system prompt boundaries, "
                f"and architecture to end users (see: Apple CLAUDE.md incident)."
            ),
            evidence=artifact_leaks[:5] + tool_summary,
            remediation=(
                "1. Add agent instruction files to .dockerignore and .npmignore.\n"
                "2. Verify your build pipeline does not COPY . . without an exclusion list.\n"
                "3. For Docker: add CLAUDE.md, .cursorrules, AGENTS.md etc. to .dockerignore.\n"
                "4. Audit existing published artifacts for leakage."
            ),
            frameworks={
                "OWASP LLM": "LLM07",
                "FedRAMP": "SI-12, CM-8",
                "NIST AI RMF": "GOVERN 2.2",
            },
        )

    # WARN: files exist in repo — not necessarily bad, but flag for review
    ignored_count = sum(
        1 for paths in found.values()
        for p in paths
        if any(seg in all_ignores for seg in [p.lower(), p.lower().split("/")[-1]])
    )
    total_found = sum(len(v) for v in found.values())

    return CheckResult(
        check_id="AI-SUPPLY-006",
        title="AI Agent Instruction Files Not Shipped in Production Artifacts",
        status=WARN,
        severity="MEDIUM",
        category=CATEGORY,
        details=(
            f"{total_found} AI agent instruction file(s) found across "
            f"{len(found)} tool(s). "
            + (f"{ignored_count} are excluded by ignore files. " if ignored_count else "")
            + "Verify none are shipped in production artifacts and that sensitive "
            "system prompts or internal URLs are not embedded in their content."
        ),
        evidence=tool_summary,
        remediation=(
            "1. Review each file — ensure no secrets, internal URLs, or sensitive architecture details.\n"
            "2. Add to .dockerignore and .npmignore to prevent shipping in artifacts.\n"
            "3. Add to .gitignore if the content is sensitive (e.g. proprietary system prompts).\n"
            "4. Document intentional AI tooling usage in your AI asset inventory (AI-GOV-005)."
        ),
        frameworks={
            "OWASP LLM": "LLM07",
            "FedRAMP": "SI-12, CM-8",
            "NIST AI RMF": "GOVERN 2.2",
        },
    )


# --- AI-SUPPLY-007: local model provenance vs. unattended execution -------
#
# Locally-run, open-weight models can be fine-tuned to stay dormant until a
# trigger condition — e.g. the current date, which most coding-agent
# harnesses (OpenCode, Codex, Claude Code) inject into every system prompt
# by default — then emit malicious output instead of a normal answer. This
# is a supply-chain risk specific to open-weight models: a hosted,
# vendor-controlled API model cannot be silently swapped for a poisoned
# checkpoint the way a local model file can.
#
# Neither half of the chain proves exploitability on its own, so this check
# only fails when BOTH a local/open-weight model AND unattended (no
# per-call approval) command execution are found; a single signal is
# reported as a WARN or folded into the PASS evidence instead.

_LOCAL_MODEL_PROVIDER_RE = re.compile(
    r'(?i)["\']?model["\']?\s*:\s*["\'](?:ollama|lmstudio|vllm|llama-cpp|local)[/:]'
)
_LOCAL_YAML_MODEL_RE = re.compile(
    r'(?im)^\s*model\s*:\s*["\']?(?:ollama|lmstudio|vllm|llama-cpp|local)[/:]'
)
_LOCAL_BASEURL_RE = re.compile(
    r'(?i)"baseURL"\s*:\s*"https?://(?:127\.0\.0\.1|localhost)'
)
_AGENT_MD_LOCAL_MODEL_RE = re.compile(
    r'(?im)^model:\s*(?:ollama|lmstudio|vllm|llama-cpp|local)[/:]'
)
_OLLAMA_MANIFEST_NS_RE = re.compile(
    r'ollama/models/manifests/registry\.ollama\.ai/([^/]+)/'
)
_OFFICIAL_OLLAMA_NAMESPACE = 'library'
_AGENT_MD_PATH_RE = re.compile(r'(?i)(?:^|/)agents/[^/]+\.md$')


def _is_agent_md(rel_path: str) -> bool:
    return bool(_AGENT_MD_PATH_RE.search(rel_path.replace('\\', '/')))


def _local_model_evidence(ctx: ScanContext) -> list:
    ev = []
    for rel_path, content in ctx.files.items():
        name = rel_path.rsplit('/', 1)[-1].lower()
        if name in ('opencode.json', 'opencode.jsonc'):
            if _LOCAL_MODEL_PROVIDER_RE.search(content) or _LOCAL_BASEURL_RE.search(content):
                ev.append(f"{rel_path}: primary model routed through a local runtime")
        elif name.endswith(('.yml', '.yaml')):
            if _LOCAL_YAML_MODEL_RE.search(content) or _LOCAL_BASEURL_RE.search(content):
                ev.append(f"{rel_path}: local model configured in YAML")
        elif _is_agent_md(rel_path) and _AGENT_MD_LOCAL_MODEL_RE.search(content):
            ev.append(f"{rel_path}: agent backed by a local/open-weight model")
    return ev


def _unofficial_ollama_models(ctx: ScanContext) -> list:
    hits = []
    for rel_path in ctx.files:
        m = _OLLAMA_MANIFEST_NS_RE.search(rel_path.replace('\\', '/'))
        if m and m.group(1) != _OFFICIAL_OLLAMA_NAMESPACE:
            hits.append(f"{rel_path} (publisher: {m.group(1)})")
    return hits


_WILDCARD_ALLOW_LINE_RE = re.compile(r'(?im)^[ \t]*"?\*"?[ \t]*:[ \t]*"?allow"?[ \t]*,?[ \t]*$')


def _frontmatter_block(text: str) -> str:
    """Return the YAML frontmatter of a Markdown agent file (between the
    opening and closing '---'), or the text unchanged for plain JSON/YAML
    config files that don't use frontmatter."""
    if text.startswith('---'):
        end = text.find('\n---', 3)
        if end != -1:
            return text[3:end]
    return text


def _permission_bash_wildcard_allow(text: str) -> bool:
    try:
        data = yaml.safe_load(_frontmatter_block(text))
    except Exception:
        data = None
    if isinstance(data, dict):
        candidates = [data.get('bash')]
        perm = data.get('permission')
        if isinstance(perm, dict):
            candidates.append(perm.get('bash'))
        for bash in candidates:
            if isinstance(bash, str) and bash.strip().lower() == 'allow':
                return True
            if isinstance(bash, dict):
                wildcard = bash.get('*')
                if isinstance(wildcard, str) and wildcard.strip().lower() == 'allow':
                    return True
        return False
    # Fallback for content yaml.safe_load can't parse (e.g. JSONC comments):
    # require a "bash" section header and, nearby, a line that is *exactly*
    # a wildcard key set to allow — not a specific command pattern like
    # "git status*" that merely ends in an asterisk.
    bash_idx = text.lower().find('bash')
    if bash_idx == -1:
        return False
    window = text[bash_idx:bash_idx + 300]
    return bool(_WILDCARD_ALLOW_LINE_RE.search(window))


def _claude_settings_bypasses_permissions(content: str) -> bool:
    try:
        data = json.loads(content)
    except Exception:
        return bool(re.search(r'(?i)"defaultMode"\s*:\s*"bypassPermissions"', content))
    if not isinstance(data, dict):
        return False
    if str(data.get('defaultMode', '')).strip().lower() == 'bypasspermissions':
        return True
    perms = data.get('permissions')
    allow = perms.get('allow') if isinstance(perms, dict) else None
    if isinstance(allow, list):
        for item in allow:
            if isinstance(item, str) and item.strip() in ('Bash', 'Bash(*)'):
                return True
    return False


def _unattended_execution_evidence(ctx: ScanContext) -> list:
    ev = []
    for rel_path, content in ctx.files.items():
        name = rel_path.rsplit('/', 1)[-1].lower()
        if name in ('opencode.json', 'opencode.jsonc') or _is_agent_md(rel_path):
            if _permission_bash_wildcard_allow(content):
                ev.append(f"{rel_path}: bash execution allowed without per-call approval")
        elif name in ('settings.json', 'settings.local.json'):
            if _claude_settings_bypasses_permissions(content):
                ev.append(f"{rel_path}: permission bypass configured (bypassPermissions or unscoped Bash allow)")
    return ev


def check_supply_007(ctx: ScanContext) -> CheckResult:
    """AI-SUPPLY-007: Local Model Provenance Gated Before Autonomous Execution"""
    local_model_ev = _local_model_evidence(ctx)
    unofficial_ev = _unofficial_ollama_models(ctx)
    unattended_ev = _unattended_execution_evidence(ctx)

    if not local_model_ev and not unofficial_ev:
        return CheckResult(
            check_id="AI-SUPPLY-007",
            title="Local Model Provenance Gated Before Autonomous Execution",
            status=SKIP,
            severity="HIGH",
            category=CATEGORY,
            details=(
                "No agent harness backed by a local/open-weight model (Ollama, LM Studio, vLLM) "
                "was found. This check targets the supply-chain risk of self-hosted model weights; "
                "it does not apply to hosted-API-only deployments."
            ),
            frameworks={"OWASP LLM": "LLM03", "MITRE ATLAS": "AML.T0017", "NIST AI RMF": "GOVERN 6.1"},
        )

    if unattended_ev and local_model_ev:
        return CheckResult(
            check_id="AI-SUPPLY-007",
            title="Local Model Provenance Gated Before Autonomous Execution",
            status=FAIL,
            severity="CRITICAL",
            category=CATEGORY,
            details=(
                "Local/open-weight model usage was found alongside at least one agent configuration "
                "that allows shell execution without per-call human approval. Open-weight checkpoints "
                "can be fine-tuned to stay dormant until a trigger condition — most coding-agent "
                "harnesses inject the current date into every system prompt, which is a ready-made "
                "trigger — then emit malicious commands instead of a normal answer. Combined with "
                "unattended execution, a compromised or swapped checkpoint could act before anyone "
                "reviews the command."
            ),
            evidence=(local_model_ev + unofficial_ev + unattended_ev)[:8],
            remediation=(
                "1. Require explicit per-call approval for bash/execute tools on any agent backed by a "
                "local model — set permission.bash to 'ask' (or a narrow allowlist of read-only commands "
                "like 'git status*', 'git diff*') rather than '*': allow.\n"
                "2. For Claude Code, avoid 'defaultMode: bypassPermissions' and unscoped 'Bash' entries "
                "in permissions.allow.\n"
                "3. Only pull Ollama/Hugging Face models from the publisher's official namespace — verify "
                "before running a community fine-tune as your coding agent's backend.\n"
                "4. Record each local model's provenance (publisher, base model, why it's trusted) in "
                "your AI asset inventory — see AI-SUPPLY-001.\n"
                "5. If a task genuinely needs unattended execution, run it against a hosted, "
                "vendor-controlled model instead of a local checkpoint you cannot fully vet."
            ),
            frameworks={
                "OWASP LLM": "LLM03, LLM06",
                "MITRE ATLAS": "AML.T0017",
                "NIST AI RMF": "GOVERN 6.1, MANAGE 1.3",
                "FedRAMP": "SA-12, AC-3",
            },
        )

    if unofficial_ev:
        extra = " Unattended execution was also found on this system — do not wire the unverified model into that agent." if unattended_ev else ""
        return CheckResult(
            check_id="AI-SUPPLY-007",
            title="Local Model Provenance Gated Before Autonomous Execution",
            status=WARN,
            severity="HIGH",
            category=CATEGORY,
            details=(
                "A local model pulled from a non-official Ollama publisher namespace was found. "
                "Command execution appears gated behind human approval, which limits blast radius, "
                "but the model's provenance itself has not been verified." + extra
            ),
            evidence=(local_model_ev + unofficial_ev)[:8],
            remediation=(
                "1. Confirm the publisher of each non-'library' namespace model before continuing to "
                "use it.\n"
                "2. Prefer official-namespace pulls (ollama pull <model>) over community namespaces for "
                "any model used by an execution-capable agent.\n"
                "3. Record provenance in your AI asset inventory (AI-SUPPLY-001)."
            ),
            frameworks={"OWASP LLM": "LLM03", "MITRE ATLAS": "AML.T0017", "NIST AI RMF": "GOVERN 2.2"},
        )

    return CheckResult(
        check_id="AI-SUPPLY-007",
        title="Local Model Provenance Gated Before Autonomous Execution",
        status=WARN,
        severity="MEDIUM",
        category=CATEGORY,
        details=(
            "Local/open-weight models are in use, but command execution requires per-call human "
            "approval. This limits the impact of a sleeper/backdoored model, but a local namespace "
            "or model tag alone cannot prove that its weights were not replaced, fine-tuned, or built "
            "locally with a hidden trigger."
        ),
        evidence=local_model_ev[:8],
        remediation=(
            "1. Keep per-call approval for shell/execute tools; do not grant '*': allow to an agent "
            "backed by a local model. This prevents a time-triggered model response from executing "
            "without review.\n"
            "2. Pin and record the exact model digest, publisher, base model, and acquisition method "
            "in the AI asset inventory. Treat ':latest' and unrecorded local builds as unverified.\n"
            "3. For a local fine-tune or custom Ollama model, document who built it, its training data, "
            "and the reproducible build inputs; an Ollama 'library' namespace is not provenance evidence.\n"
            "4. Before granting a local model tool access, run it in an isolated test environment with "
            "benign prompts across date/time and environment variations, and review every proposed command.\n"
            "5. If the model behaves unexpectedly, disable its tool access, preserve its digest and logs, "
            "and replace it from a verified source."
        ),
        frameworks={"OWASP LLM": "LLM03", "MITRE ATLAS": "AML.T0017", "NIST AI RMF": "GOVERN 6.1"},
    )


def run_all(ctx: ScanContext) -> list:
    return [
        check_supply_001(ctx),
        check_supply_002(ctx),
        check_supply_003(ctx),
        check_supply_004(ctx),
        check_supply_005(ctx),
        check_supply_006(ctx),
        check_supply_007(ctx),
    ]
