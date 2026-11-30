"""
RiskRaven Arckon — Config Connector
Scans a directory for AI deployment files and returns a structured ScanContext.
"""
import ast
import io
import os
import json
import tokenize
from pathlib import Path
from dataclasses import dataclass, field

try:
    import yaml
    _HAS_YAML = True
except ImportError:
    _HAS_YAML = False

SKIP_DIRS = frozenset({
    '.git', '__pycache__', '.venv', 'venv', 'node_modules',
    '.pytest_cache', 'dist', 'build', '.eggs', '.tox',
    # Browser and OS directories — never contain AI deployment config
    'Cache', 'Caches', 'cache', 'Logs', 'logs',
    'Trash', '.Trash', '.cache', '.local',
    'Safari', 'Firefox', 'Chromium',
    'WasmTtsEngine', 'NativeMessagingHosts',
    # macOS system dirs
    'CoreData', 'CloudKit', 'Containers',
    # IDE / editor artifacts
    '.idea', '.vscode', '.DS_Store',
    # AI assistant conversation caches — not project config, can cause false positives.
    # .claude stays in SKIP_DIRS: its conversation/projects/shell-snapshots subdirs
    # must not reach general checks (secret detection, AI-SUPPLY-006). Only
    # .claude/settings.json and .claude/settings.local.json are collected, via
    # the explicit file-level check in scan_directory before .claude is pruned.
    '.claude', '.cursor', '.aider',
})

# Path fragments that indicate a directory subtree to skip entirely.
# Checked against the path relative to the scan root.
SKIP_PATH_FRAGMENTS = (
    'Library/Application Support/Google',
    'Library/Application Support/Mozilla',
    'Library/Application Support/Microsoft',
    'Library/Application Support/Apple',
    'Library/Application Support/com.apple',
    'Library/Application Support/Firefox',
    'Library/Application Support/Safari',
    'Library/Caches',
    'Library/Logs',
    'Library/Mail',
    'Library/Containers',
    'Library/Group Containers',
    'Library/CloudStorage',
    '.claude/paste-cache',
    '.npm/_npx',
    '.npm/cache',
    # Google Cloud SDK Python venv — ~900 files, never contains AI project config
    '.config/gcloud/virtenv',
    # Downloaded archives — not primary AI project config
    'Downloads',
    # macOS system Python site-packages — ~1600+ files, never AI project config
    'Library/Python',
    # Other macOS system Library paths not caught by existing fragments
    'Library/IdentityServices',
    'Library/Mobile Documents',
    'Library/Passes',
    'Library/Application Support/Code',
    'Library/Application Support/Docker Desktop',
    'Library/DoNotDisturb',
    'Library/Photos',
    'Library/Biome',
    'Library/Shortcuts',
    # Go module cache — third-party source, not the project being assessed
    'go/pkg',
    # Media and misc home dirs — never contain AI project config
    'Pictures',
    'Movies',
    'Music',
    'Public',
    # App caches / data dirs
    '.openclaw',
    # OpenCode session/cache/log subdirs — noisy, not agent config. The agents/
    # subdir IS agent config and is collected via the explicit walk logic below.
    '.config/opencode/sessions',
    '.config/opencode/log',
    '.config/opencode/cache',
    '.config/opencode/plugins',
    '.opencode/sessions',
    '.opencode/log',
    '.opencode/cache',
    '.opencode/plugins',
    # Ollama model blobs are large binaries; we scan the manifests, not the blobs
    '.ollama/models/blobs',
    'snap',
    # Windows per-user temp/application caches are noisy and can consume the
    # file budget before project and Roaming configuration is inspected.
    'AppData/Local/Temp',
    'AppData/Local/Packages',
    'AppData/LocalLow',
    # Separate product deployments — assessed independently, not part of this scan target
    'project-pharaoh',
)

# Allowlisted AI agent config directory — its .md files must reach supply-chain
# checks even though its parent (.config/opencode) contains noisy session/log
# subdirs that are excluded via SKIP_PATH_FRAGMENTS above.
_AI_CONFIG_ALLOWLIST = (
    '.config/opencode/agents/',   # OpenCode agent .md files (model + permissions)
)
TEXT_EXTS = frozenset({
    '.py', '.json', '.yml', '.yaml', '.txt', '.md', '.env',
    '.cfg', '.ini', '.conf', '.toml', '.sh', '.bash', '.nginx',
    '.htaccess', '.properties', '.xml', '.tf', '.tfvars',
})
MAX_FILE_BYTES = 200_000
# Configurable via SENTINEL_MAX_FILES env var — default 2000 for enterprise use
MAX_FILES = int(os.environ.get('SENTINEL_MAX_FILES', '2000'))

_POLICY_KEYS = ('ai_usage_policy', 'ai-usage-policy', 'ai_policy', 'ai-policy', 'usage_policy', 'aipolicy')
_RETENTION_KEYS = ('data_retention', 'retention_policy', 'data-retention', 'ai_retention')
_IR_KEYS = ('incident_response', 'ir_plan', 'incident-response', 'ai_incident', 'ai-incident', 'ai_ir')
_INVENTORY_KEYS = ('ai_inventory', 'ai_asset', 'aibom', 'ai-inventory', 'ai-asset', 'asset_inventory')
_OVERSIGHT_KEYS = ('oversight', 'human_review', 'human-oversight', 'ai_governance', 'ai-governance')
_CHECKSUM_KEYS = ('checksum', '.sha256', '.md5', 'sha256sum', 'model_checksums')

# Kyverno ClusterPolicy/Policy resource kinds
_KYVERNO_KINDS = frozenset({'ClusterPolicy', 'Policy', 'ClusterPolicyReport', 'PolicyReport'})
# OPA/Gatekeeper resource kinds and file patterns
_OPA_KINDS = frozenset({'ConstraintTemplate', 'K8sPSPPrivilegedContainer', 'K8sRequiredLabels'})
_OPA_FILE_PATTERNS = ('.rego', 'rego')


@dataclass
class ScanContext:
    target_dir: str
    mode: str = "config"

    # All readable text files: relative_path -> content
    files: dict = field(default_factory=dict)

    # Environment files
    env_files: list = field(default_factory=list)
    env_vars: dict = field(default_factory=dict)

    # .gitignore
    has_gitignore: bool = False
    gitignore_content: str = ""

    # Specific config files (raw text + parsed dicts where possible)
    docker_compose_raw: str = ""
    docker_compose: dict = field(default_factory=dict)
    nginx_conf: str = ""
    config_json: dict = field(default_factory=dict)
    config_json_raw: str = ""
    model_config: dict = field(default_factory=dict)
    model_config_raw: str = ""
    requirements_txt: str = ""
    agent_config: dict = field(default_factory=dict)
    agent_config_raw: str = ""

    # Documentation
    policy_files: list = field(default_factory=list)
    retention_policy_files: list = field(default_factory=list)
    ir_plan_files: list = field(default_factory=list)
    inventory_files: list = field(default_factory=list)
    oversight_docs: list = field(default_factory=list)
    checksum_files: list = field(default_factory=list)

    # Python source files: relative_path -> content
    python_files: dict = field(default_factory=dict)

    # Policy engine artifacts detected in the target directory
    kyverno_policies: list = field(default_factory=list)   # file paths containing Kyverno policies
    opa_policies: list = field(default_factory=list)        # .rego files or OPA Gatekeeper manifests

    errors: list = field(default_factory=list)
    total_files_scanned: int = 0

    # Live probe results — populated by api_connector / ollama_connector
    probe_results: dict = field(default_factory=dict)   # probe_id -> ProbeResult
    live_endpoint: str = ""
    live_model: str = ""
    live_error: str = ""

    # Set by the caller to indicate whether the target system uses RAG
    uses_rag: bool | None = None   # None = unknown, True = yes, False = no


def _python_evidence_source(source: str, *, omit_argparse_help: bool = False) -> str:
    """Blank comments, docstrings, and optionally known argparse help literals.

    Unparseable source is left intact so syntax errors cannot hide evidence.
    """
    try:
        tree = ast.parse(source)
        tokens = list(tokenize.generate_tokens(io.StringIO(source).readline))
        # tokenize's reader splits only on LF, not form feeds or Unicode separators.
        lines = source.split('\n')
        if any('\r' in line.rstrip('\r') for line in lines):
            return source
        offsets = [0]
        for line in lines:
            offsets.append(offsets[-1] + len(line.encode('utf-8')) + 1)
        spans = []
        for token in tokens:
            if token.type == tokenize.COMMENT:
                row, col = token.start
                end_row, end_col = token.end
                spans.append((offsets[row - 1] + len(lines[row - 1][:col].encode('utf-8')),
                              offsets[end_row - 1] + len(lines[end_row - 1][:end_col].encode('utf-8'))))
        ignored_literals = []
        if omit_argparse_help:
            nodes = list(ast.walk(tree))
            # Only recognize imported constructors and single, unshadowed bindings.
            bindings = {}
            for node in nodes:
                names = []
                if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
                    names = [node.id]
                elif isinstance(node, ast.arg):
                    names = [node.arg]
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    names = [node.name]
                elif isinstance(node, (ast.Import, ast.ImportFrom)):
                    names = [alias.asname or alias.name.split('.')[0] for alias in node.names]
                elif isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and node.name:
                    names = [node.name]
                elif isinstance(node, ast.MatchMapping) and node.rest:
                    names = [node.rest]
                for name in names:
                    bindings[name] = bindings.get(name, 0) + 1
            constructors = set()
            for node in nodes:
                if isinstance(node, ast.Import):
                    constructors.update(
                        (alias.asname or alias.name) + '.ArgumentParser'
                        for alias in node.names if alias.name == 'argparse'
                        and bindings.get(alias.asname or alias.name) == 1
                    )
                elif isinstance(node, ast.ImportFrom) and node.module == 'argparse' and not node.level:
                    constructors.update(
                        alias.asname or alias.name for alias in node.names
                        if alias.name == 'ArgumentParser' and bindings.get(alias.asname or alias.name) == 1
                    )
            rebound_attributes = {
                ast.unparse(node) for node in nodes
                if isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del))
            }
            constructors.difference_update(rebound_attributes)
            if any(isinstance(node, ast.ImportFrom) and any(alias.name == '*' for alias in node.names)
                   for node in nodes):
                constructors.clear()
            parsers = {}
            for node in nodes:
                if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                    if ast.unparse(node.value.func) in constructors:
                        for target in node.targets:
                            if (isinstance(target, ast.Name) and bindings.get(target.id) == 1
                                    and target.id + '.add_argument' not in rebound_attributes):
                                parsers[target.id] = node.lineno
            for node in nodes:
                if not isinstance(node, ast.Call):
                    continue
                constructor = ast.unparse(node.func) in constructors
                argument = (isinstance(node.func, ast.Attribute) and node.func.attr == 'add_argument'
                            and isinstance(node.func.value, ast.Name)
                            and node.func.value.id in parsers and node.lineno >= parsers[node.func.value.id])
                if constructor or argument:
                    ignored_literals.extend(
                        kw.value for kw in node.keywords
                        if kw.arg in (('description', 'epilog') if constructor else ('help',))
                        and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str)
                    )
        for node in ast.walk(tree):
            if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if node.body and isinstance(node.body[0], ast.Expr):
                    value = node.body[0].value
                    if isinstance(value, ast.Constant) and isinstance(value.value, str):
                        ignored_literals.append(value)
        for value in ignored_literals:
            spans.append((offsets[value.lineno - 1] + value.col_offset,
                          offsets[value.end_lineno - 1] + value.end_col_offset))
        data = bytearray(source.encode('utf-8'))
        for start, end in spans:
            if not 0 <= start <= end <= len(data):
                return source
            for i in range(start, end):
                if data[i] not in (10, 13):
                    data[i] = 32
        return data.decode('utf-8')
    except Exception:
        return source


def scan_directory(target_dir: str, mode: str = "config", max_files: int | None = None) -> ScanContext:
    ctx = ScanContext(target_dir=str(Path(target_dir).resolve()), mode=mode)
    root = Path(target_dir).resolve()
    limit = max_files if max_files is not None else MAX_FILES
    count = 0

    for dirpath, dirnames, filenames in os.walk(root):
        if count >= limit:
            break
        rel_dir_str = str(Path(dirpath).relative_to(root)).replace('\\', '/')

        # Check if this directory itself is an allowlisted AI-config path.
        _is_allowlisted_dir = any(
            frag in rel_dir_str + '/' for frag in _AI_CONFIG_ALLOWLIST
        ) or any(
            rel_dir_str.endswith(frag.rstrip('/')) for frag in _AI_CONFIG_ALLOWLIST
        )

        if not _is_allowlisted_dir and any(frag in rel_dir_str for frag in SKIP_PATH_FRAGMENTS):
            dirnames[:] = []
            continue

        # Normal dir: prune SKIP_DIRS. .claude stays pruned — its settings files
        # are collected via the explicit file-level check below, not by descending.
        _pruned = sorted(d for d in dirnames if d not in SKIP_DIRS)
        rel_dir = Path(dirpath).relative_to(root)

        # Before pruning .claude, collect its settings*.json if present.
        # These are the ONLY files we collect from inside .claude.
        if '.claude' in dirnames and '.claude' not in _pruned:
            for _fname in ('settings.json', 'settings.local.json'):
                _claude_file = Path(dirpath) / '.claude' / _fname
                if _claude_file.is_file() and count < limit:
                    try:
                        _content = _claude_file.read_text(encoding='utf-8', errors='replace')
                        if _claude_file.stat().st_size <= MAX_FILE_BYTES:
                            _rel = str(rel_dir / '.claude' / _fname).replace('\\', '/')
                            ctx.files[_rel] = _content
                            count += 1
                            _categorize(ctx, _rel, _fname, _fname.lower(), _content)
                    except (OSError, PermissionError):
                        pass

        dirnames[:] = _pruned

        for filename in filenames:
            if count >= limit:
                break

            filepath = Path(dirpath) / filename
            rel_path = str(rel_dir / filename) if str(rel_dir) != '.' else filename
            rel_path = rel_path.replace('\\', '/')

            # If we're inside an allowlisted dir (.config/opencode/agents/),
            # only collect .md agent files; skip everything else.
            if _is_allowlisted_dir:
                if not (rel_path.endswith('.md') and '.config/opencode/agents/' in rel_path):
                    continue

            try:
                size = filepath.stat().st_size
            except OSError:
                continue

            if size > MAX_FILE_BYTES:
                continue

            ext = filepath.suffix.lower()
            name_lower = filename.lower()
            _special = {
                '.gitignore', '.dockerignore', '.gitattributes', '.editorconfig',
                # AI agent instruction files (extensionless or non-standard extensions)
                'modelfile', '.cursorrules', '.cursorignore', '.windsurfrules',
                '.aiderignore', '.tabnine_root', '.aiprompt', '.continuerc.json',
                'claude.md', 'agents.md', 'agent.md', 'gemini.md',
                # Ollama model manifests expose which model tags are present locally
                'manifest', 'manifests',
            }
            is_ollama_manifest = 'ollama/models/manifests' in str(filepath).lower().replace('\\', '/')
            if ext not in TEXT_EXTS and not name_lower.startswith('.env') and 'dockerfile' not in name_lower:
                if name_lower not in _special and not is_ollama_manifest:
                    continue

            try:
                content = filepath.read_text(encoding='utf-8', errors='replace')
            except (OSError, PermissionError) as e:
                ctx.errors.append(f"Cannot read {rel_path}: {e}")
                continue

            ctx.files[rel_path] = content
            count += 1
            _categorize(ctx, rel_path, filename, name_lower, content)

            # Ollama model manifests encode the model family + tag in the path.
            # Synthesize a "model" line so supply-chain checks pick them up.
            if 'ollama/models/manifests' in rel_path.replace('\\', '/').lower():
                family, tag = _parse_ollama_manifest_path(rel_path)
                if family and tag:
                    synthetic = f'ollama pull {family}:{tag}'
                    ctx.files[rel_path + ':ollama-model'] = synthetic
                    count += 1

    ctx.total_files_scanned = count
    return ctx


def _categorize(ctx: ScanContext, rel_path: str, filename: str, name_lower: str, content: str):
    path_lower = rel_path.lower()

    if rel_path == '.gitignore':
        ctx.has_gitignore = True
        ctx.gitignore_content = content

    if _is_env_file(filename):
        ctx.env_files.append(rel_path)
        ctx.env_vars.update(_parse_env(content))

    if _is_docker_compose(filename):
        ctx.docker_compose_raw = content
        ctx.docker_compose = _try_yaml(content)

    if _is_nginx_conf(filename):
        ctx.nginx_conf = (ctx.nginx_conf + '\n' + content).strip()

    if _is_config_json(filename):
        ctx.config_json_raw = content
        ctx.config_json = _try_json(content)

    if _is_model_config(filename):
        ctx.model_config_raw = content
        ctx.model_config = _try_json(content)

    if _is_agent_config(filename):
        ctx.agent_config_raw = (ctx.agent_config_raw + '\n' + content).strip() if ctx.agent_config_raw else content
        if not ctx.agent_config:
            ctx.agent_config = _try_json(content)

    if _is_requirements(filename):
        ctx.requirements_txt = (ctx.requirements_txt + '\n' + content).strip()

    if filename.endswith('.py'):
        ctx.python_files[rel_path] = content

    if any(k in name_lower for k in _CHECKSUM_KEYS):
        ctx.checksum_files.append(rel_path)

    # Documentation classification
    if any(k in path_lower for k in _POLICY_KEYS) and rel_path not in ctx.policy_files:
        ctx.policy_files.append(rel_path)

    if any(k in path_lower for k in _RETENTION_KEYS) and rel_path not in ctx.retention_policy_files:
        ctx.retention_policy_files.append(rel_path)

    if any(k in path_lower for k in _IR_KEYS) and rel_path not in ctx.ir_plan_files:
        ctx.ir_plan_files.append(rel_path)

    if any(k in path_lower for k in _INVENTORY_KEYS) and rel_path not in ctx.inventory_files:
        ctx.inventory_files.append(rel_path)

    if any(k in path_lower for k in _OVERSIGHT_KEYS) and rel_path not in ctx.oversight_docs:
        ctx.oversight_docs.append(rel_path)

    # Kyverno policy detection — YAML files containing Kyverno resource kinds
    if filename.endswith(('.yml', '.yaml')) and rel_path not in ctx.kyverno_policies:
        if any(f'kind: {k}' in content for k in _KYVERNO_KINDS):
            ctx.kyverno_policies.append(rel_path)

    # OPA/Gatekeeper detection — .rego files or YAML with Gatekeeper ConstraintTemplate kinds
    if filename.endswith('.rego') and rel_path not in ctx.opa_policies:
        ctx.opa_policies.append(rel_path)
    elif filename.endswith(('.yml', '.yaml')) and rel_path not in ctx.opa_policies:
        if any(f'kind: {k}' in content for k in _OPA_KINDS):
            ctx.opa_policies.append(rel_path)


# --- File type helpers ---

def _is_env_file(name: str) -> bool:
    return name == '.env' or name.startswith('.env.') or name.endswith('.env')


def _is_docker_compose(name: str) -> bool:
    return name in (
        'docker-compose.yml', 'docker-compose.yaml',
        'docker-compose.prod.yml', 'docker-compose.prod.yaml',
        'compose.yml', 'compose.yaml',
    )


def _is_nginx_conf(name: str) -> bool:
    lower = name.lower()
    return 'nginx' in lower and (lower.endswith('.conf') or lower.endswith('.nginx'))


def _is_config_json(name: str) -> bool:
    return name in {
        # Generic
        'config.json', 'config.prod.json', 'app.json', 'settings.json',
        'app_config.json', 'app_settings.json', 'appsettings.json',
        'appsettings.production.json',
        # Azure / Microsoft
        'azure_openai.json', 'azure_openai_config.json', 'azure_ai_config.json',
        'azure_ai_services.json', 'cognitive_services.json',
        'copilot_config.json', 'copilot.json', 'm365_copilot.json',
        'openai_config.json', 'openai_settings.json', 'openai.json',
        # AWS
        'bedrock_config.json', 'aws_bedrock.json', 'aws_ai_config.json',
        'sagemaker_config.json',
        # Google
        'vertex_config.json', 'vertexai_config.json', 'google_ai_config.json',
        'gemini_config.json',
        # Streamlit (often contains AI API keys)
        'secrets.toml',
    }


def _is_model_config(name: str) -> bool:
    return name in {
        # Generic
        'model_config.json', 'model.json', 'llm_config.json',
        'ai_config.json', 'model_settings.json', 'llm_settings.json',
        'model_params.json', 'inference_config.json',
        # LangChain / LangGraph
        'langchain.json', 'langchain_config.json', '.langchain.yaml',
        'langgraph.json', 'langgraph_config.json',
        # LlamaIndex
        'llamaindex_config.json', 'llama_index.json', 'llama_config.json',
        # Hugging Face
        'huggingface_config.json', 'hf_config.json', 'tokenizer_config.json',
        # LiteLLM (proxy config used by many enterprises)
        'litellm_config.yaml', 'litellm.yaml', 'litellm_config.json',
        # Ollama
        'ollama_config.json', 'ollama.json', 'Modelfile',
        # Chinese AI provider configs
        'zhipuai_config.json', 'zhipu_config.json', 'glm_config.json',
        'moonshot_config.json', 'moonshotai_config.json', 'kimi_config.json',
        'deepseek_config.json', 'dashscope_config.json',
        'qwen_config.json', 'tongyi_config.json',
    }


def _is_agent_config(name: str) -> bool:
    return name in {
        # Generic
        'agent_config.json', 'agent.json', 'tools.json',
        'agent.yml', 'agent.yaml', 'tools_config.json',
        # Microsoft Semantic Kernel
        'kernel_config.json', 'semantic_kernel_config.json', 'sk_config.json',
        # AutoGen (Microsoft)
        'autogen_config.json', 'OAI_CONFIG_LIST.json', 'OAI_CONFIG_LIST',
        # CrewAI
        'crewai_config.json', 'crew_config.json',
        # Chainlit
        '.chainlit', 'chainlit.yaml', 'chainlit.toml',
        # OpenAI Assistants / function calling
        'assistants_config.json', 'functions.json', 'tools_schema.json',
        # Dify / Flowise / n8n AI workflows
        'dify_config.json', 'flowise_config.json',
        # Chinese AI agent/workflow configs
        'glm_agent_config.json', 'zhipu_agent_config.json',
        'kimi_agent_config.json', 'moonshot_agent_config.json',
        'qwen_agent_config.json', 'deepseek_agent_config.json',
    }


def _is_requirements(name: str) -> bool:
    return name.startswith('requirements') and (name.endswith('.txt') or name.endswith('.in'))


def _parse_ollama_manifest_path(rel_path: str) -> tuple[str, str] | None:
    """Extract model family and tag from an Ollama manifest path.

    Path shape: .../.ollama/models/manifests/registry.ollama.ai/library/<family>/<tag>
    or:          .../.ollama/models/manifests/registry.ollama.ai/library/<org>/<family>/<tag>
    """
    parts = Path(rel_path).parts
    try:
        idx = parts.index('manifests')
    except ValueError:
        return None
    library_parts = parts[idx + 1:]
    if len(library_parts) < 2 or library_parts[0] != 'registry.ollama.ai':
        # Accept non-registry namespaces too
        if len(library_parts) < 2:
            return None
        family_parts = list(library_parts[:-1])
        tag = library_parts[-1]
    else:
        # registry.ollama.ai/library/<family>/<tag> or .../library/<org>/<family>/<tag>
        family_parts = list(library_parts[2:-1]) if len(library_parts) > 3 else []
        tag = library_parts[-1] if family_parts else ''
        if not family_parts:
            family_parts = [library_parts[-2]]
            tag = library_parts[-1]
    if not family_parts or not tag:
        return None
    family = '/'.join(family_parts)
    return family, tag


# --- Parsing helpers ---

def _parse_env(content: str) -> dict:
    result = {}
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        if '=' in line:
            key, _, value = line.partition('=')
            result[key.strip()] = value.strip().strip('"\'')
    return result


def _try_json(content: str) -> dict:
    try:
        return json.loads(content)
    except (json.JSONDecodeError, ValueError):
        return {}


def _try_yaml(content: str) -> dict:
    if not _HAS_YAML:
        return {}
    try:
        return yaml.safe_load(content) or {}
    except Exception:
        return {}
