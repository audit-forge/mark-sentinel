from pathlib import Path

import pytest

from checks import FAIL, PASS, WARN
from checks.deploy import check_deploy_001
from checks.output_safety import check_out_005
from checks.supply_chain import check_supply_004, check_supply_005
from connectors.config_connector import ScanContext, _python_evidence_source, scan_directory


def context(source, path='checks/arbitrary.py'):
    return ScanContext(
        target_dir='.', files={path: source, 'ai_runtime_config.json': '{"ai_inference_enabled": true}'},
        python_files={path: source},
    )


def test_model_examples_are_not_live_evidence():
    source = '''"""CLI: --model gpt-4o"""
# model='gpt-4o'
class Example:
    """model='gpt-4o'"""
    async def sample(self):
        """--model gpt-4o"""
model = 'gpt-4o-2024-11-20'
'''
    result = check_supply_005(context(source))
    assert result.status == PASS
    assert not any('(floating)' in item for item in result.evidence)


@pytest.mark.parametrize('source', [
    "model='gpt-4o'", "client.create(model='gpt-4o')",
    '''config = "model='gpt-4o'"''',
    '''script = """client.create(model='gpt-4o')"""''',
    "def broken(:\n model='gpt-4o'",
])
def test_live_and_embedded_models_remain_detected(source):
    assert check_supply_005(context(source)).status == FAIL


def test_source_blanking_preserves_live_strings_and_unicode_positions():
    source = '''"""model='gpt-4o'"""; model='gpt-4o-2024-11-20'
label = '\u00e9'; model='gpt-4o' # model='gpt-4'
'''
    filtered = _python_evidence_source(source)
    assert len(filtered.splitlines()) == len(source.splitlines())
    assert "model='gpt-4o-2024-11-20'" in filtered
    assert "model='gpt-4o'" in filtered
    assert "model='gpt-4'" not in filtered


def test_output_comments_docstrings_and_descriptions_are_not_sinks():
    source = '''"""eval(response.text); document.write(response.text)"""
# os.system(response.text)
def example():
    """exec(response.text); node.innerHTML = response.text"""
patterns = [
    (re.compile(r'os\\.system\\s*\\('), 'os.system() call'),
    (re.compile(r'eval\\('), 'eval() call'),
    (re.compile(r'exec\\('), 'exec() call'),
    (re.compile(r'innerHTML\\s*='), 'dangerouslySetInnerHTML'),
]
description = 'eval() call'
'''
    assert check_out_005(context(source)).status == PASS


@pytest.mark.parametrize('source, description', [
    ('eval(\n response.text\n)', 'eval() call'),
    ('exec(response.text)', 'exec() call'),
    ('os.system(response.text)', 'os.system() call'),
    ('subprocess.run(\n response.text,\n shell=True\n)', 'shell=True'),
    ('cursor.execute(f"SELECT {response.text}")', 'SQL string formatting'),
    ('db.execute("SELECT " + response.text)', 'SQL string formatting'),
    ('cursor.execute("SELECT {}".format(response.text))', 'SQL string formatting'),
    ('render_template_string(response.text)', 'render_template_string'),
    ('''page = """<script>node.innerHTML = result.text;</script>"""''', 'innerHTML assignment'),
    ('''page = f"""<script>document.write({result.text});</script>"""''', 'document.write'),
    ('''page = '<div dangerouslySetInnerHTML={data} />' ''', 'dangerouslySetInnerHTML'),
    ('''patterns = [(re.compile('safe'), exec(response.text))]''', 'exec() call'),
    ('def broken(:\n eval(response.text)', 'eval() call'),
])
def test_real_sinks_cannot_hide_in_scanner_named_files(source, description):
    result = check_out_005(context(source, 'checks/output_safety.py'))
    assert result.status in (FAIL, WARN)
    assert any(description in item for item in result.evidence)


def test_parameterized_sql_and_inert_python_strings_are_not_calls():
    source = '''cursor.execute("SELECT * FROM t WHERE id=?", (response.text,))
label = "os.system() call, eval() call, exec() call"
'''
    assert check_out_005(context(source)).status == PASS


@pytest.mark.parametrize('root_content, nested_content, expected', [
    ('.env\n*.env\n', '__pycache__/\n', PASS),
    ('__pycache__/\n', '.env\n', WARN),
    (None, '.env\n', WARN),
])
def test_only_root_gitignore_provides_root_coverage(tmp_path, root_content, nested_content, expected):
    if root_content is not None:
        (tmp_path / '.gitignore').write_text(root_content)
    nested = tmp_path / 'nested'
    nested.mkdir()
    (nested / '.gitignore').write_text(nested_content)
    ctx = scan_directory(str(tmp_path))
    assert ctx.has_gitignore == (root_content is not None)
    assert ctx.gitignore_content == (root_content or '')
    assert ctx.files['nested/.gitignore'] == nested_content
    assert check_deploy_001(ctx).status == expected


def test_direct_context_root_coverage_is_unchanged():
    ctx = ScanContext(target_dir='.', has_gitignore=True, gitignore_content='.env\n')
    assert check_deploy_001(ctx).status == PASS


def test_static_shadow_ai_remains_insufficient_evidence():
    assert check_supply_004(context("model='gpt-4o-2024-11-20'")).status == WARN


def test_scanner_source_descriptions_do_not_report_python_sinks():
    source = (Path(__file__).resolve().parents[1] / 'checks/output_safety.py').read_text()
    assert check_out_005(context(source)).status == PASS


@pytest.mark.parametrize('imports, constructor', [
    ('import argparse', 'argparse.ArgumentParser'),
    ('import argparse as ap', 'ap.ArgumentParser'),
    ('from argparse import ArgumentParser as Parser', 'Parser'),
])
def test_known_argparse_literal_help_is_not_model_evidence(imports, constructor):
    source = f'''{imports}
parser = {constructor}(description="model='gpt-4o'", epilog='--model llama3')
parser.add_argument('--model', help="model='gpt-4o'")
model = 'gpt-4o-2024-11-20'
'''
    assert check_supply_005(context(source)).status == PASS


@pytest.mark.parametrize('source', [
    '''parser.add_argument('--model', help="model='gpt-4o'")''',
    '''client.create(description="model='gpt-4o'")''',
    '''import argparse
parser = argparse.ArgumentParser()
parser.add_argument('--model', help=client.create(model='gpt-4o'))
''',
    '''import argparse
parser = argparse.ArgumentParser()
parser = client
parser.add_argument('--model', help="model='gpt-4o'")
''',
    '''import argparse
argparse = client
parser = argparse.ArgumentParser(description="model='gpt-4o'")
''',
    '''import argparse
argparse.ArgumentParser = client
parser = argparse.ArgumentParser(description="model='gpt-4o'")
''',
    '''import argparse
parser = argparse.ArgumentParser()
parser.add_argument = client
parser.add_argument('--model', help="model='gpt-4o'")
''',
    '''import argparse
parser = argparse.ArgumentParser()
config = "model='gpt-4o'"
parser.add_argument('--model', help=config)
''',
    '''import argparse
parser = argparse.ArgumentParser(description=f"model='gpt-4o' {value}")
''',
    '''import argparse
parser = argparse.ArgumentParser(epilog="model='gpt-4o'"
''',
])
def test_unknown_or_executable_help_and_model_defaults_remain_evidence(source):
    assert check_supply_005(context(source)).status == FAIL


def test_argparse_default_is_not_blanked_or_declared_pinned():
    source = '''import argparse
parser = argparse.ArgumentParser()
parser.add_argument('--model', default='gpt-4o', help='model choice')
'''
    filtered = _python_evidence_source(source, omit_argparse_help=True)
    assert "default='gpt-4o'" in filtered
    # Defaults aren't model assignments in the existing regex vocabulary.
    assert check_supply_005(context(source)).status == WARN


@pytest.mark.parametrize('model, status', [
    ('llama3.1:8b-instruct-q4_K_M', PASS),
    ('llama3.1:latest', FAIL),
    ('llama3.1:latest-version', PASS),
    ('llama3.1', FAIL),
    ('gpt-4o-mini', FAIL),
    ('gpt-4o-2024-11-20', PASS),
    ('claude-sonnet-4-6', FAIL),
])
def test_complete_model_tokens_not_family_prefixes(model, status):
    result = check_supply_005(context(f"model='{model}'"))
    assert result.status == status
    inventory = next(item for item in result.evidence if item.startswith('Models detected:'))
    assert inventory == f"Models detected: {model} ({'pinned' if status == PASS else 'floating'})"


def test_pinned_ollama_command_has_no_floating_prefix_hit():
    result = check_supply_005(context('command = "ollama pull llama3.1:8b-instruct-q4_K_M"'))
    assert result.status == PASS


@pytest.mark.parametrize('config, status', [
    ('image: registry.example/agent:latest', WARN),
    ('# image: registry.example/agent:latest', WARN),
    ('# model: custom:latest', WARN),
    ('model: custom:latest', FAIL),
    ('{"model": "custom:latest"}', FAIL),
    ('model = "custom:latest"', FAIL),
    ('OLLAMA_MODEL=custom:latest', FAIL),
    ('model: custom:latest-version', WARN),
    ('image: registry.example/agent:latest\nmodel: custom:latest', FAIL),
    ('{"image": "registry.example/agent:latest", "model": "custom:latest"}', FAIL),
    ('{"image": "registry.example/agent:latest", "model": "gpt-4o-2024-11-20"}', PASS),
])
def test_latest_tags_are_model_scoped_not_image_scoped(config, status):
    assert check_supply_005(context(config, 'deployment.yaml')).status == status


@pytest.mark.parametrize('separator', ['\f', '\u2028', '\u0085'])
@pytest.mark.parametrize('newline', ['\n', '\r\n'])
def test_non_lf_separators_do_not_shift_source_blanking(separator, newline):
    source = f'''"""\u00e9{separator} model='gpt-4'; os.system(response.text)"""; model='gpt-4o'
# \u00e9{separator} model='gpt-4'
class Example:
    """\u00e9{separator} model='gpt-4'"""
    pass
builtins.eval(response.text)
'''.replace('\n', newline)
    filtered = _python_evidence_source(source)
    assert "model='gpt-4o'" in filtered
    assert "model='gpt-4'" not in filtered
    assert 'builtins.eval(response.text)' in filtered
    assert filtered.count('\n') == source.count('\n')
    assert check_supply_005(context(source)).status == FAIL
    result = check_out_005(context(source))
    assert result.status in (FAIL, WARN)
    assert any(':6 ' in item and 'eval()' in item for item in result.evidence)
    assert not any('os.system()' in item for item in result.evidence)


@pytest.mark.parametrize('prefix', ['\f', '\u2028', '\u0085', '\ud800'])
def test_unusual_prefixes_cannot_hide_live_model_or_sink(prefix):
    source = prefix + '''"""documentation"""; model='gpt-4o'
exec(response.text)
'''
    assert "model='gpt-4o'" in _python_evidence_source(source)
    assert check_supply_005(context(source)).status == FAIL
    assert check_out_005(context(source)).status in (FAIL, WARN)


@pytest.mark.parametrize('stage', ['parse', 'tokenize', 'offset'])
def test_filter_exception_returns_original_source(monkeypatch, stage):
    import ast
    import connectors.config_connector as connector

    source = '"""documentation"""; model="gpt-4o"'
    if stage == 'offset':
        tree = ast.parse(source)
        tree.body[0].value.lineno = 999
        monkeypatch.setattr(connector.ast, 'parse', lambda source: tree)
    else:
        def broken(*args, **kwargs):
            raise RuntimeError('filter failure')
        if stage == 'parse':
            monkeypatch.setattr(connector.ast, 'parse', broken)
        else:
            monkeypatch.setattr(connector.tokenize, 'generate_tokens', broken)
    assert _python_evidence_source(source) == source


@pytest.mark.parametrize('source', [
    'builtins.eval(response.text)',
    'import builtins as b\nb.eval(response.text)',
    'self.exec(response.text)',
    'from builtins import eval as evaluate\nevaluate(response.text)',
    'run = builtins.exec\nrun(response.text)',
    'page = b"<script>node.innerHTML = result.text;</script>"',
    r'page = b"\xff<script>document.write(result.text);</script>"',
    'patterns = [(re.compile("safe"), "node.innerHTML = response.text")]',
    'patterns = [(re.compile("safe"), b"document.write(response.text)")]',
    'patterns = [(re.compile("safe"), "dangerouslySetInnerHTML={data}")]',
])
def test_qualified_code_execution_and_embedded_js_are_not_exempt(source):
    assert check_out_005(context(source)).status in (FAIL, WARN)


@pytest.mark.parametrize('source, sql', [
    ('worker.execute("job")', False),
    ('worker.execute(f"job-{number}")', False),
    ('worker.execute(command)', False),
    ('cursor.execute(query)', True),
    ('self.db.execute(build_query(data))', True),
    ('unknown.execute("SELECT " + response.text)', True),
    ('unknown.execute(f"UPDATE table SET value={response.text}")', True),
])
def test_execute_requires_sql_evidence_but_unknown_dynamic_calls_still_warn(source, sql):
    result = check_out_005(context(source))
    assert any('SQL string formatting' in item for item in result.evidence) == sql
    if source == 'worker.execute("job")':
        assert result.status == PASS
    else:
        assert result.status in (FAIL, WARN)
        if not sql:
            assert any('Dynamic execute() call' in item for item in result.evidence)


@pytest.mark.parametrize('key', ['llm_model', 'model_id', 'chat_model', 'LLM_MODEL', 'CHAT_MODEL', 'image_model'])
@pytest.mark.parametrize('format', ['json', 'yaml', 'env'])
def test_latest_unknown_model_aliases_are_not_suppressed_as_images(key, format):
    config = {
        'json': f'{{"image": "registry/agent:latest", "{key}": "custom:latest"}}',
        'yaml': f'image: registry/agent:latest\n{key}: custom:latest',
        'env': f'IMAGE=registry/agent:latest\n{key}=custom:latest',
    }[format]
    assert check_supply_005(context(config, f'deployment.{format}')).status == FAIL


def test_nested_model_under_image_object_is_not_exempt():
    config = '{"image": {"model_id": "custom:latest"}}'
    assert check_supply_005(context(config, 'deployment.json')).status == FAIL


@pytest.mark.parametrize('binding', [
    'try:\n    run()\nexcept Exception as {name}:\n    pass',
    'match data:\n    case {name}:\n        pass',
    'match data:\n    case [*{name}]:\n        pass',
    'match data:\n    case {{**{name}}}:\n        pass',
    'import something as {name}',
    'from something import *',
])
@pytest.mark.parametrize('name', ['argparse', 'parser'])
def test_argparse_exception_pattern_and_import_rebinding_is_conservative(binding, name):
    source = '''import argparse
parser = argparse.ArgumentParser()
''' + binding.format(name=name) + '''
parser.add_argument('--model', help="model='gpt-4o'")
'''
    assert check_supply_005(context(source)).status == FAIL


@pytest.mark.parametrize('source', [
    'worker.execute(command)',
    'pipeline.execute(cmd)',
    'worker.execute(f"task-{number}")',
    'def broken(:\n    pipeline.execute(cmd)',
])
def test_ambiguous_execute_is_warning_only_without_sanitizer(source):
    result = check_out_005(context(source))
    assert result.status == WARN
    assert result.severity == 'MEDIUM'
    assert any('Dynamic execute() call' in item for item in result.evidence)
    assert not any('Sanitization library usage detected' in item for item in result.evidence)


@pytest.mark.parametrize('sink', [
    'eval(response.text)',
    'builtins.exec(response.text)',
    'os.system(response.text)',
    'cursor.execute(\n    f"SELECT {response.text}"\n)',
    'db.execute(query)',
    'unknown.execute("SELECT " + response.text)',
    'page = "<script>node.innerHTML = response.text</script>"',
])
def test_ambiguous_execute_does_not_downgrade_strong_sinks(sink):
    result = check_out_005(context('pipeline.execute(cmd)\n' + sink))
    assert result.status == FAIL
    assert result.severity == 'CRITICAL'
    assert any('Dynamic execute() call' in item for item in result.evidence)
    assert any('Dynamic execute() call' not in item for item in result.evidence)


def test_assignment_alias_detection_does_not_unparse_literal_payloads(monkeypatch):
    import checks.output_safety as scanner

    unparse = scanner.ast.unparse
    def checked(node):
        assert not isinstance(node, (scanner.ast.Constant, scanner.ast.List, scanner.ast.Dict))
        return unparse(node)
    monkeypatch.setattr(scanner.ast, 'unparse', checked)
    source = '''payload = {"values": [1, 2, 3]}
label = "plain text"
run = builtins.eval
run(response.text)
'''
    assert check_out_005(context(source)).status == FAIL


@pytest.mark.parametrize('key', ['model', 'model_version', 'model_id', 'llm_model', 'chat_model', 'image_model'])
@pytest.mark.parametrize('format', ['json', 'yaml', 'env'])
def test_bare_latest_model_versions_are_detected(key, format):
    config = {
        'json': f'{{"{key}": "latest"}}',
        'yaml': f'{key}: latest',
        'env': f'{key.upper()}=latest',
    }[format]
    assert check_supply_005(context(config, f'deployment.{format}')).status == FAIL


@pytest.mark.parametrize('config', [
    'runtime_image: registry/agent:latest',
    'BASE_IMAGE=registry/agent:latest',
    'base_image: latest',
    'images: registry/agent:latest',
    'images: latest',
    'images:\n  - registry/agent:latest',
    '{"images": ["registry/agent:latest"]}',
    '{"base_image": "registry/agent:latest", "images": "latest"}',
])
def test_image_latest_variants_are_not_model_findings(config):
    assert check_supply_005(context(config, 'deployment.yaml')).status == WARN


@pytest.mark.parametrize('config', [
    '{"images": {"model_id": "latest"}}',
    'base_image: latest\nchat_model: latest',
    'images:\n  - registry/agent:latest\nmodel_version: latest',
    'image_model: latest',
    'model_image: latest',
])
def test_image_exclusions_cannot_hide_explicit_model_versions(config):
    assert check_supply_005(context(config, 'deployment.yaml')).status == FAIL
