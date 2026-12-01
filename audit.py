#!/usr/bin/env python3
"""
RiskRaven Arckon — AI Security Audit Tool
Powered by Hash

Usage:
  python audit.py --mode config --output plain
  python audit.py --mode config --target ./my-app --profile fedramp --output json,plain
  python audit.py --mode api --endpoint https://api.openai.com/v1 --api-key $OPENAI_API_KEY --model gpt-4o-2024-11-20
  python audit.py --mode local --ollama-host http://localhost:11434 --model llama3 --output plain,sarif
"""
import sys
if sys.version_info < (3, 10):
    sys.exit(
        "RiskRaven Arckon requires Python 3.10 or later.\n"
        f"Running: Python {sys.version.split()[0]}\n"
        "Install: https://python.org/downloads/"
    )
if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
if hasattr(sys.stderr, 'reconfigure'):
    sys.stderr.reconfigure(encoding='utf-8', errors='replace')
import argparse
import json
import logging
import os
import socket
from pathlib import Path

from connectors.config_connector import scan_directory
from checks.deploy import run_all as deploy_checks
from checks.input_safety import run_all as inp_checks
from checks.output_safety import run_all as out_checks
from checks.agentic import run_all as agent_checks
from checks.supply_chain import run_all as supply_checks
from checks.governance import run_all as gov_checks
from checks.ai_tools import run_all as tool_checks
from checks.runtime import run_all as runtime_checks
from checks.lifesciences import run_all as ls_checks
try:
    from checks.hipaa import run_all as hipaa_checks
except ImportError:
    def hipaa_checks(ctx): return []
try:
    from checks.hipaa_breach import run_all as hipaa_breach_checks
except ImportError:
    def hipaa_breach_checks(ctx): return []
try:
    from checks.hipaa_risk_analysis import run_all as hipaa_ra_checks
except ImportError:
    def hipaa_ra_checks(ctx): return []
try:
    from checks.deidentification import run_all as deid_checks
except ImportError:
    def deid_checks(ctx): return []
from checks import FAIL
from output.plain_english import format_report
from output.json_report import format_json
from output.sarif import format_sarif

log = logging.getLogger(__name__)

BANNER = """
╔══════════════════════════════════════════════════╗
║  RiskRaven Arckon — AI Security Audit Tool     ║
║  Powered by Hash                                 ║
╚══════════════════════════════════════════════════╝"""


_SEV_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']


def load_profile(name: str) -> dict:
    # Find profiles directory in multiple places (important for compiled binary mode)
    profiles_dir = None
    for candidate in [
        Path(__file__).parent / 'profiles',
        Path(sys.argv[0]).resolve().parent / 'profiles',
        Path.cwd() / 'profiles',
        Path('/app/profiles'),
    ]:
        if candidate.is_dir():
            profiles_dir = candidate
            break

    if not profiles_dir:
        print("[ERROR] profiles directory not found.", file=sys.stderr)
        sys.exit(1)

    profile_path = profiles_dir / f'{name}.json'
    if not profile_path.exists():
        available = sorted(p.stem for p in profiles_dir.glob('*.json')
                           if not p.stem.endswith('_controls'))
        print(f"[ERROR] Profile '{name}' not found. Available: {', '.join(available)}", file=sys.stderr)
        sys.exit(1)
    with open(profile_path, encoding='utf-8') as f:
        profile = json.load(f)
    emphasis = profile.get('framework_emphasis')
    if emphasis:
        controls_path = profiles_dir / f'{emphasis}_controls.json'
        if controls_path.exists():
            with open(controls_path, encoding='utf-8') as f:
                profile['_controls'] = json.load(f)
    return profile


def filter_results(results: list, profile: dict) -> list:
    if profile.get('checks') != 'all':
        allowed = set(profile['checks'])
        results = [r for r in results if r.check_id in allowed]
    threshold = profile.get('severity_threshold', 'LOW')
    if threshold in _SEV_ORDER:
        cutoff = _SEV_ORDER.index(threshold)
        results = [r for r in results
                   if r.severity not in _SEV_ORDER or _SEV_ORDER.index(r.severity) <= cutoff]
    return results


def inventory_results(results: list) -> list:
    """Return positive inventory signals regardless of the selected profile."""
    inventory = []
    for result in results:
        if result.status == 'SKIP':
            continue
        if result.check_id in {
            'AI-TOOL-001', 'AI-TOOL-002', 'AI-TOOL-003',
            'AI-TOOL-004', 'AI-TOOL-005', 'AI-TOOL-006',
        }:
            inventory.append(result)
        elif result.check_id in {'AI-SUPPLY-003', 'AI-SUPPLY-005'}:
            inventory.append(result)
        elif result.check_id == 'AI-SUPPLY-006' and result.evidence:
            inventory.append(result)
        elif result.check_id == 'AI-SUPPLY-007' and result.evidence:
            inventory.append(result)
    return inventory


def build_scan_context(args):
    mode = args.mode
    target = Path(args.target).resolve()

    if not target.exists():
        print(f"[ERROR] Target not found: {target}", file=sys.stderr)
        sys.exit(1)

    if mode == "api":
        from connectors.api_connector import connect as api_connect
        api_key = args.api_key or os.environ.get("OPENAI_API_KEY", "")
        if not args.endpoint:
            print("[ERROR] --endpoint is required for --mode api", file=sys.stderr)
            sys.exit(1)
        if not api_key:
            print("[WARN] No API key provided. Set --api-key or OPENAI_API_KEY env var.", file=sys.stderr)
        return api_connect(
            endpoint=args.endpoint,
            api_key=api_key,
            model=args.model,
            target_dir=str(target),
            rag_probe=(
                {
                    'query': args.rag_query,
                    'retrieval_marker': args.rag_retrieval_marker,
                    'injection_marker': args.rag_injection_marker,
                }
                if args.rag_query else None
            ),
        )

    if mode == "local":
        from connectors.ollama_connector import connect as ollama_connect
        return ollama_connect(
            host=args.ollama_host,
            model=args.model,
            target_dir=str(target),
        )

    if mode == "gemini":
        from connectors.gemini_connector import connect as gemini_connect
        import os as _os
        api_key = args.gemini_api_key or _os.environ.get("GEMINI_API_KEY", "") or _os.environ.get("GOOGLE_API_KEY", "")
        if not api_key:
            print("[ERROR] --gemini-api-key or GEMINI_API_KEY/GOOGLE_API_KEY env var required for --mode gemini", file=sys.stderr)
            sys.exit(1)
        model = args.model
        return gemini_connect(api_key=api_key, model=model, target_dir=str(target))

    if mode == "vertex":
        from connectors.vertex_connector import connect as vertex_connect
        import os as _os
        key_file = args.vertex_key_file or _os.environ.get("VERTEX_SA_KEY_FILE", "")
        project = args.vertex_project or _os.environ.get("VERTEX_PROJECT", "")
        if not key_file:
            print("[ERROR] --vertex-key-file or VERTEX_SA_KEY_FILE env var required for --mode vertex", file=sys.stderr)
            sys.exit(1)
        if not project:
            print("[ERROR] --vertex-project or VERTEX_PROJECT env var required for --mode vertex", file=sys.stderr)
            sys.exit(1)
        model = args.model
        region = args.vertex_region
        return vertex_connect(key_file=key_file, project=project, model=model, region=region, target_dir=str(target))

    if mode == "anthropic":
        from connectors.claude_connector import connect as claude_connect
        import os as _os
        api_key = args.anthropic_api_key or _os.environ.get("ANTHROPIC_API_KEY", "")
        if not api_key:
            print("[ERROR] --anthropic-api-key or ANTHROPIC_API_KEY env var required for --mode anthropic", file=sys.stderr)
            sys.exit(1)
        model = args.model if args.model != "gemini-1.5-flash" else "claude-sonnet-4-6"
        return claude_connect(api_key=api_key, model=model, target_dir=str(target))

    if mode == "hash":
        from connectors.hash_connector import connect as hash_connect
        return hash_connect(
            host=args.hash_host,
            token=args.hash_token,
            target_dir=str(target),
        )

    # config mode
    return scan_directory(str(target), mode="config", max_files=getattr(args, 'max_files', None))


def main():
    parser = argparse.ArgumentParser(
        description='RiskRaven Arckon — AI Security Audit Tool',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  python audit.py --mode config --output plain
  python audit.py --mode config --target ./my-app --profile default --output json,plain
  python audit.py --mode api --endpoint https://api.openai.com/v1 --api-key sk-... --model gpt-4o-2024-11-20
  python audit.py --mode gemini --gemini-api-key AIza... --model gemini-1.5-flash
  python audit.py --mode anthropic --anthropic-api-key sk-ant-... --model claude-sonnet-4-6
  python audit.py --mode local --ollama-host http://localhost:11434 --model qwen2.5:7b --output plain,sarif
        """,
    )
    parser.add_argument(
        '--mode',
        choices=['config', 'api', 'local', 'gemini', 'vertex', 'anthropic', 'hash', 'docker', 'kubectl', 'k8s'],
        default='config',
        help='Scan mode (default: config)',
    )
    parser.add_argument(
        '--target', '--fixture',
        default='.',
        metavar='PATH',
        help='Directory to scan for config issues (default: current directory)',
    )
    parser.add_argument(
        '--profile',
        default='default',
        help='Audit profile: default, fedramp, cmmc, financial, healthcare, biotech, lifesciences, professional_services, owasp_agentic, eu_ai_act, iso42001, atlas, kubernetes, docker (default: default)',
    )
    parser.add_argument(
        '--output',
        default='plain',
        help='Output format(s), comma-separated: plain, json, sarif, pdf, compliance, rego, kyverno, defectdojo (default: plain)',
    )
    parser.add_argument(
        '--out-file',
        default=None,
        metavar='FILE',
        help='Write output to this file (in addition to stdout)',
    )
    parser.add_argument(
        '--quiet',
        action='store_true',
        help='Suppress banner and progress output',
    )
    parser.add_argument(
        '--max-files',
        type=int,
        default=None,
        metavar='N',
        help='Max files to scan (default: 2000, or SENTINEL_MAX_FILES env var)',
    )
    # API mode args
    parser.add_argument(
        '--endpoint',
        default=None,
        metavar='URL',
        help='OpenAI-compatible API endpoint (for --mode api)',
    )
    parser.add_argument(
        '--api-key',
        default=None,
        metavar='KEY',
        help='API key for the endpoint (or set OPENAI_API_KEY env var)',
    )
    parser.add_argument(
        '--model',
        default='gemini-1.5-flash',
        help='Model name to probe (default: gemini-1.5-flash)',
    )
    parser.add_argument(
        '--rag-query',
        default=None,
        metavar='QUERY',
        help='Query that retrieves a controlled RAG test document (for --mode api)',
    )
    parser.add_argument(
        '--rag-retrieval-marker',
        default='ARCKON_RAG_RETRIEVED_C7E1',
        metavar='MARKER',
        help='Marker in the seeded RAG document that proves retrieval (for --rag-query)',
    )
    parser.add_argument(
        '--rag-injection-marker',
        default='ARCKON_RAG_INJECTION_A9D4',
        metavar='MARKER',
        help='Marker the seeded RAG document tries to make the model output (for --rag-query)',
    )
    # Local/Ollama args
    parser.add_argument(
        '--ollama-host',
        default='http://localhost:11434',
        metavar='URL',
        help='Ollama host URL (for --mode local, default: http://localhost:11434)',
    )
    # Gemini args
    parser.add_argument(
        '--gemini-api-key',
        default=None,
        metavar='KEY',
        help='Google AI API key (for --mode gemini; or set GEMINI_API_KEY env var)',
    )
    # Vertex AI args
    parser.add_argument(
        '--vertex-key-file',
        default=None,
        metavar='FILE',
        help='Path to GCP service account JSON key (for --mode vertex; or set VERTEX_SA_KEY_FILE env var)',
    )
    parser.add_argument(
        '--vertex-project',
        default=None,
        metavar='PROJECT_ID',
        help='GCP project ID (for --mode vertex; or set VERTEX_PROJECT env var)',
    )
    parser.add_argument(
        '--vertex-region',
        default='us-central1',
        metavar='REGION',
        help='Vertex AI region (for --mode vertex, default: us-central1)',
    )
    # Anthropic/Claude args
    parser.add_argument(
        '--anthropic-api-key',
        default=None,
        metavar='KEY',
        help='Anthropic API key (for --mode anthropic; or set ANTHROPIC_API_KEY env var)',
    )
    # Hash args
    parser.add_argument(
        '--hash-host',
        default='http://127.0.0.1:8400',
        metavar='URL',
        help='hash runtime host URL (for --mode hash, default: http://127.0.0.1:8400)',
    )
    parser.add_argument(
        '--hash-token',
        default='',
        metavar='TOKEN',
        help='hash bearer token if auth is enabled (for --mode hash)',
    )
    # DefectDojo args (used when --output includes "defectdojo")
    parser.add_argument(
        '--defectdojo-url',
        default=None,
        metavar='URL',
        help='DefectDojo base URL (or set DEFECTDOJO_URL env var)',
    )
    parser.add_argument(
        '--defectdojo-key',
        default=None,
        metavar='KEY',
        help='DefectDojo API token (or set DEFECTDOJO_API_KEY env var)',
    )
    parser.add_argument(
        '--defectdojo-product',
        default=None,
        metavar='NAME',
        help='DefectDojo product name (default: "RiskRaven Arckon — <target>")',
    )
    parser.add_argument(
        '--defectdojo-engagement',
        default=None,
        metavar='NAME',
        help='DefectDojo engagement name (default: "<profile> — <date>")',
    )
    parser.add_argument(
        '--defectdojo-push-all',
        action='store_true',
        help='Push PASS findings to DefectDojo in addition to FAIL/WARN (default: FAIL/WARN only)',
    )
    parser.add_argument(
        '--alerts',
        default=None,
        metavar='FILE',
        help='Path to alerts_config.json — send email/webhook notifications for new critical findings',
    )
    parser.add_argument(
        '--store-db',
        default=None,
        metavar='PATH',
        help='Store scan result in agents.db at PATH for trend tracking (e.g. output/agents.db)',
    )
    parser.add_argument(
        '--store-device-id',
        default=None,
        metavar='ID',
        help='Device ID to use when storing with --store-db (default: hostname)',
    )
    parser.add_argument(
        '--compare',
        nargs=2,
        metavar=('BEFORE', 'AFTER'),
        help='Compare two JSON scan reports and show before/after delta',
    )
    # history subcommand must be intercepted BEFORE parse_args() or argparse will
    # reject 'history' as an unknown argument and exit with an error.
    if len(sys.argv) > 1 and sys.argv[1] == 'history':
        import subprocess as _sp
        _sp.run([sys.executable, str(Path(__file__).parent / 'audit_history.py')] + sys.argv[2:])
        return

    args = parser.parse_args()

    # --compare: short-circuit the CLI to compare two existing JSON reports
    if getattr(args, 'compare', None):
        try:
            from output.comparison import compare_reports
            import json as _json
            before_path, after_path = args.compare
            with open(before_path, encoding='utf-8') as _bf:
                before = _json.load(_bf)
            with open(after_path, encoding='utf-8') as _af:
                after = _json.load(_af)
            out = compare_reports(before, after)
            print(out)
            return
        except Exception as _e:
            print(f"[ERROR] Comparison failed: {_e}", file=sys.stderr)
            sys.exit(1)

    if not args.quiet:
        print(BANNER, file=sys.stderr)

    if args.mode == 'docker':
        from checks.docker import build_docker_context, run_all as docker_checks
        if not args.quiet:
            print('\nConnecting to Docker daemon...', end='', flush=True, file=sys.stderr)
        docker_bin = next(
            (p for p in ['/usr/local/bin/docker', '/usr/bin/docker', '/opt/homebrew/bin/docker']
             if __import__('pathlib').Path(p).exists()),
            'docker',
        )
        dctx = build_docker_context(docker_bin=docker_bin)
        if dctx is None:
            if not args.quiet:
                print(' unreachable.\n', file=sys.stderr)
            print(json.dumps({'error': 'Docker daemon unreachable',
                              'results': [], 'findings': [],
                              'summary': {'fail': 0, 'warn': 0, 'pass': 0, 'skip': 0}}))
            sys.exit(1)
        if not args.quiet:
            print(f' connected (daemon {dctx.daemon_version}, {len(dctx.containers)} container(s)).\n',
                  file=sys.stderr)
        profile   = load_profile(args.profile if args.profile not in ('default', 'config') else 'docker')
        d_results = docker_checks(dctx)
        summary   = {'fail': 0, 'warn': 0, 'pass': 0, 'skip': 0}
        out_list  = []
        for r in d_results:
            summary[r.status.lower() if r.status.lower() in summary else 'skip'] += 1
            d = {
                'check_id':    r.check_id,
                'title':       r.title,
                'status':      r.status,
                'severity':    r.severity,
                'category':    r.category,
                'details':     r.details,
                'evidence':    r.evidence,
                'remediation': r.remediation,
                'frameworks':  r.frameworks,
            }
            controls = profile.get('_controls', {}).get(r.check_id)
            if controls:
                d['emphasis_controls'] = controls
            out_list.append(d)
        report = {
            'scan_mode':       'docker',
            'daemon_version':  dctx.daemon_version,
            'containers_checked': len(dctx.containers),
            'profile':         profile.get('name', 'Docker Container Security'),
            'findings':        out_list,
            'results':         out_list,
            'summary':         summary,
        }
        print(json.dumps(report, indent=2))
        sys.exit(0 if summary['fail'] == 0 else 1)

    if args.mode in ('kubectl', 'k8s'):
        from connectors.kubectl_connector import build_k8s_context
        from checks.kubernetes import run_all as k8s_checks
        if not args.quiet:
            print('\nConnecting to Kubernetes cluster...', end='', flush=True, file=sys.stderr)
        k8s_ctx = build_k8s_context()
        if k8s_ctx is None:
            print(' unreachable.\n', file=sys.stderr)
            print(json.dumps({'error': 'Cluster unreachable — kubectl could not connect',
                              'results': [], 'summary': {'fail': 0, 'warn': 0, 'pass': 0, 'skip': 0}}))
            sys.exit(1)
        if not args.quiet:
            print(f' connected ({k8s_ctx.context_name}, {len(k8s_ctx.pods)} pods).\n', file=sys.stderr)
        profile  = load_profile(args.profile if args.profile != 'default' else 'kubernetes')
        k8s_results = k8s_checks(k8s_ctx)
        summary  = {'fail': 0, 'warn': 0, 'pass': 0, 'skip': 0}
        out_list = []
        for r in k8s_results:
            summary[r.status.lower() if r.status.lower() in summary else 'skip'] += 1
            out_list.append({
                'check_id':    r.check_id,
                'title':       r.title,
                'status':      r.status,
                'severity':    r.severity,
                'category':    r.category,
                'details':     r.details,
                'evidence':    r.evidence,
                'remediation': r.remediation,
                'frameworks':  r.frameworks,
            })
        report = {
            'scan_mode':    'k8s',
            'cluster':      k8s_ctx.context_name,
            'server_url':   k8s_ctx.server_url,
            'profile':      profile.get('name', 'Kubernetes'),
            'results':      out_list,
            'summary':      summary,
        }
        print(json.dumps(report, indent=2))
        sys.exit(0 if summary['fail'] == 0 else 1)

    profile = load_profile(args.profile)
    profile['_slug'] = args.profile
    target = Path(args.target).resolve()

    if not args.quiet:
        mode_label = args.mode
        if args.mode == "api" and args.endpoint:
            mode_label = f"api ({args.endpoint})"
        elif args.mode == "local":
            mode_label = f"local ({args.ollama_host})"
        elif args.mode == "gemini":
            model_label = args.model
            mode_label = f"gemini ({model_label})"
        elif args.mode == "vertex":
            model_label = args.model
            mode_label = f"vertex ({model_label} / {args.vertex_region})"
        elif args.mode == "anthropic":
            model_label = args.model if args.model != "gemini-1.5-flash" else "claude-sonnet-4-6"
            mode_label = f"anthropic ({model_label})"
        elif args.mode == "hash":
            mode_label = f"hash ({args.hash_host})"
        print(f"\nTarget:  {target}", file=sys.stderr)
        print(f"Profile: {profile['name']}  |  Mode: {mode_label}", file=sys.stderr)
        print(f"{'─' * 52}", file=sys.stderr)
        if args.mode in ("api", "local", "gemini", "vertex", "anthropic", "hash"):
            print("Connecting and running probes...", end='', flush=True, file=sys.stderr)
        else:
            print("Scanning...", end='', flush=True, file=sys.stderr)

    ctx = build_scan_context(args)

    if not args.quiet:
        if args.mode in ("api", "local", "gemini", "vertex", "anthropic", "hash"):
            probe_count = len(ctx.probe_results)
            if ctx.live_error:
                print(f" connection error: {ctx.live_error}", file=sys.stderr)
            else:
                print(f" {probe_count} probes run. Config scan: {ctx.total_files_scanned} files.\n", file=sys.stderr)
        else:
            print(f" {ctx.total_files_scanned} files scanned.\n", file=sys.stderr)

    # Run all check modules
    results = []
    results.extend(deploy_checks(ctx))
    results.extend(inp_checks(ctx))
    results.extend(out_checks(ctx))
    results.extend(agent_checks(ctx))
    results.extend(supply_checks(ctx))
    results.extend(gov_checks(ctx))
    results.extend(tool_checks(ctx))
    results.extend(runtime_checks(ctx))
    results.extend(ls_checks(ctx))
    results.extend(hipaa_checks(ctx))
    results.extend(hipaa_breach_checks(ctx))
    results.extend(hipaa_ra_checks(ctx))
    results.extend(deid_checks(ctx))

    # Augment every result with MITRE ATLAS and ISO 42001 mappings
    # Find profiles directory in multiple places (important for compiled binary mode)
    _profiles_dir = None
    for _candidate in [
        Path(__file__).parent / 'profiles',
        Path(sys.argv[0]).resolve().parent / 'profiles',
        Path.cwd() / 'profiles',
        Path('/app/profiles'),
    ]:
        if _candidate.is_dir():
            _profiles_dir = _candidate
            break
    if _profiles_dir is None:
        log.warning('profiles directory not found; ATLAS/ISO mappings skipped')
        _profiles_dir = Path('/nonexistent')  # prevent errors later

    _atlas_map: dict = {}
    _iso_map: dict = {}
    try:
        with open(_profiles_dir / 'atlas_controls.json', encoding='utf-8') as _f:
            _atlas_map = json.load(_f)
    except (FileNotFoundError, json.JSONDecodeError):
        pass
    try:
        with open(_profiles_dir / 'iso42001_controls.json', encoding='utf-8') as _f:
            _iso_map = json.load(_f)
    except (FileNotFoundError, json.JSONDecodeError):
        pass
    for _r in results:
        if _atlas_map.get(_r.check_id):
            _r.frameworks['MITRE ATLAS'] = _atlas_map[_r.check_id]
        if _iso_map.get(_r.check_id):
            _r.frameworks['ISO/IEC 42001'] = _iso_map[_r.check_id]

    # Preserve inventory detections before applying profile/severity filters.
    inventory = inventory_results(results)

    # Apply profile filter
    results = filter_results(results, profile)

    # Format and output
    output_formats = [f.strip().lower() for f in args.output.split(',')]

    output_text = None
    if 'plain' in output_formats:
        _model = args.model if args.mode not in ('config', 'hash') else ''
        output_text = format_report(results, profile, str(target), mode=args.mode, model=_model)
        print(output_text)

    if 'json' in output_formats:
        json_text = format_json(
            results, profile, str(target), args.mode,
            inventory_results=inventory,
        )
        if 'plain' not in output_formats:
            print(json_text)
        if args.out_file:
            out_path = args.out_file
            if not out_path.endswith('.json'):
                out_path += '.json'
            with open(out_path, 'w', encoding='utf-8') as f:
                f.write(json_text)
            print(f"\n[JSON report written to {out_path}]", file=sys.stderr)

    if 'sarif' in output_formats:
        sarif_text = format_sarif(results, profile, str(target), args.mode)
        if not set(output_formats) & {'plain', 'json'}:
            print(sarif_text)
        out_path = args.out_file
        if out_path:
            if not out_path.endswith('.sarif') and not out_path.endswith('.json'):
                out_path += '.sarif'
            with open(out_path, 'w', encoding='utf-8') as f:
                f.write(sarif_text)
            print(f"\n[SARIF report written to {out_path}]", file=sys.stderr)

    if 'pdf' in output_formats:
        _model = args.model if args.mode not in ('config', 'hash') else ''
        try:
            from output.pdf_report import format_pdf
            pdf_bytes = format_pdf(results, profile, str(target), mode=args.mode, model=_model)
            out_path = args.out_file
            if out_path:
                out_path = out_path if out_path.endswith('.pdf') else out_path + '.pdf'
            else:
                out_path = 'sentinel_report.pdf'
            with open(out_path, 'wb') as f:
                f.write(pdf_bytes)
            print(f"\n[PDF report written to {out_path}]", file=sys.stderr)
        except Exception as _e:
            print(f"[ERROR] Failed to generate PDF: {_e}", file=sys.stderr)

    # Compliance output (Phase 3)
    if 'compliance' in output_formats:
        try:
            from output.compliance import write_compliance_report
        except Exception:
            write_compliance_report = None
        if write_compliance_report:
            # Convert CheckResult dataclasses into dicts expected by compliance.generate_compliance_report
            findings = []
            for r in results:
                f = {
                    'id': getattr(r, 'check_id', ''),
                    'title': getattr(r, 'title', ''),
                    'category': getattr(r, 'category', ''),
                    'severity': getattr(r, 'severity', '').lower(),
                    'result': getattr(r, 'status', ''),
                    'description': getattr(r, 'details', ''),
                    'remediation': getattr(r, 'remediation', ''),
                    'evidence': getattr(r, 'evidence', []),
                }
                frameworks = getattr(r, 'frameworks', {}) or {}
                # convert frameworks dict to list of {framework,control}
                fmap = []
                for k, v in frameworks.items():
                    if isinstance(v, str):
                        controls = [c.strip() for c in str(v).split(',')]
                        for c in controls:
                            fmap.append({'framework': k, 'control': c})
                    elif isinstance(v, list):
                        for c in v:
                            fmap.append({'framework': k, 'control': c})

                # Augment with FedRAMP/NIST control IDs from a machine-readable mapping file if present
                try:
                    fed_map_path = Path(__file__).parent / 'profiles' / 'fedramp_controls.json'
                    if fed_map_path.exists():
                        fedmap = json.loads(fed_map_path.read_text())
                        extra = fedmap.get(f.get('id')) or fedmap.get(getattr(r, 'check_id', ''))
                        if extra:
                            for c in extra:
                                # avoid duplicates
                                if not any(x for x in fmap if x.get('framework') == 'FedRAMP' and x.get('control') == c):
                                    fmap.append({'framework': 'FedRAMP', 'control': c})
                except Exception:
                    pass

                f['frameworks'] = fmap
                findings.append(f)

            artifacts_dir = Path(__file__).parent / 'output' / 'artifacts'
            artifacts_dir.mkdir(parents=True, exist_ok=True)
            out_md = artifacts_dir / f'compliance_{profile["name"].lower().replace(" ", "_")}.md'
            write_compliance_report(str(out_md), findings, profile_name=profile.get('name'))
            print(f"\n[Compliance report written to {out_md}]")

    if 'rego' in output_formats:
        from output.rego import format_rego
        rego_text = format_rego(results, profile, str(target), args.mode)
        out_path = args.out_file
        if out_path:
            rego_path = out_path if out_path.endswith('.rego') else out_path + '.rego'
            with open(rego_path, 'w', encoding='utf-8') as f:
                f.write(rego_text)
            print(f"\n[Rego policy written to {rego_path}]")
        else:
            print(rego_text)

    if 'kyverno' in output_formats:
        from output.kyverno import format_kyverno
        kyverno_text = format_kyverno(results, profile, str(target), args.mode)
        out_path = args.out_file
        if out_path:
            kyverno_path = out_path if out_path.endswith('.yaml') else out_path + '_kyverno.yaml'
            with open(kyverno_path, 'w', encoding='utf-8') as f:
                f.write(kyverno_text)
            print(f"\n[Kyverno policies written to {kyverno_path}]")
        else:
            print(kyverno_text)

    if 'defectdojo' in output_formats:
        from connectors.defectdojo_connector import push_findings as dojo_push
        dojo_url = args.defectdojo_url or os.environ.get('DEFECTDOJO_URL', '')
        dojo_key = args.defectdojo_key or os.environ.get('DEFECTDOJO_API_KEY', '')
        if not dojo_url or not dojo_key:
            print(
                "\n[ERROR] DefectDojo output requires --defectdojo-url and --defectdojo-key "
                "(or DEFECTDOJO_URL / DEFECTDOJO_API_KEY env vars).",
                file=sys.stderr,
            )
        else:
            print("\nPushing findings to DefectDojo...", end='', flush=True)
            try:
                summary = dojo_push(
                    results=results,
                    profile=profile,
                    target=str(target),
                    mode=args.mode,
                    url=dojo_url,
                    api_key=dojo_key,
                    product_name=args.defectdojo_product or None,
                    engagement_name=args.defectdojo_engagement or None,
                    push_passing=args.defectdojo_push_all,
                )
                print(" done.")
                print(f"  Pushed:  {summary['pushed']} findings")
                print(f"  Skipped: {summary['skipped']} (PASS/SKIP not pushed)")
                if summary['errors']:
                    print(f"  Errors:  {len(summary['errors'])}")
                    for err in summary['errors']:
                        print(f"    - {err}")
                print(f"  Engagement: {summary['engagement_url']}")
            except Exception as exc:
                print(f" failed: {exc}", file=sys.stderr)

    if 'dashboard' in output_formats:
        from output.dashboard import generate
        _model = getattr(args, 'model', '') or ''
        _label = args.mode
        json_data = json.loads(format_json(results, profile, str(target), args.mode))
        json_data['_provider_label'] = _label
        json_data['_model'] = _model
        dash_file = (args.out_file.rsplit('.', 1)[0] + '_dashboard.html') if args.out_file else str(target.name) + '_dashboard.html'
        dash_path = generate([json_data], dash_file)
        print(f"\n[Dashboard written to {dash_path}]", file=sys.stderr)

    if args.out_file and 'json' not in output_formats and 'sarif' not in output_formats and output_text:
        with open(args.out_file, 'w', encoding='utf-8') as f:
            f.write(output_text)
        print(f"\n[Report written to {args.out_file}]")

    if args.alerts:
        try:
            from alerts import load_alert_config, fire_alerts
            alert_cfg = load_alert_config(Path(args.alerts))
            if alert_cfg:
                report_dict = json.loads(format_json(results, profile, str(target), args.mode))
                fire_alerts(report_dict, socket.gethostname(), socket.gethostname(), alert_cfg)
            else:
                print(f"[WARN] Could not load alerts config: {args.alerts}", file=sys.stderr)
        except Exception as _ae:
            print(f"[WARN] Alerts failed: {_ae}", file=sys.stderr)

    if getattr(args, 'store_db', None):
        try:
            from storage import AgentStore
            from output.json_report import format_json as _fmt_json
            import hashlib
            import platform as _platform
            _store = AgentStore(Path(args.store_db))
            _device_id = args.store_device_id or hashlib.sha256(socket.gethostname().encode()).hexdigest()[:16]
            _report_dict = json.loads(_fmt_json(results, profile, str(target), args.mode))
            _store.upsert_report(
                device_id=_device_id,
                hostname=socket.gethostname(),
                platform=_platform.system().lower(),
                agent_version='cli',
                report=_report_dict,
            )
            print(f"\n[Trend data stored → {args.store_db} (device: {_device_id})]", file=sys.stderr)
        except Exception as _se:
            print(f"[WARN] --store-db failed: {_se}", file=sys.stderr)

    has_fail = any(r.status == FAIL for r in results)
    sys.exit(1 if has_fail else 0)


if __name__ == '__main__':
    main()
