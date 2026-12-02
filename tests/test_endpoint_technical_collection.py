"""Synthetic observations only: no host discovery, network or credential reads."""

import copy
import json
import os
import socket
import stat
import subprocess
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from connectors import endpoint_technical_evidence as collector
from connectors.endpoint_technical_assessment import (
    evaluate_technical_evidence, validate_technical_evidence,
)


CANARY = "PHI-CANARY-secret-patient-123"
ATTRS = ["pid", "name", "exe", "create_time", "uids"]
RESOLVE_OWNER_HOME = collector._owner_home


class Files:
    """Descriptor-relative OS fake, including no-follow and bounded reads."""

    def __init__(self):
        self.nodes = {}
        self.fds = {}
        self.offsets = {}
        self.opened = []
        self.reads = []
        self.next_fd = 10
        self.add("/", mode=0o755, directory=True, uid=0)
        self.add("/home", mode=0o755, directory=True, uid=0)
        self.add("/home/current", mode=0o700, directory=True)

    def add(self, path, data=b"", *, mode=0o600, directory=False, uid=1000, acl=()):
        parent = path.rsplit("/", 1)[0] or "/"
        if path != "/" and parent not in self.nodes:
            self.add(parent, mode=0o700, directory=True, uid=uid)
        self.nodes[path] = SimpleNamespace(
            st_mode=(stat.S_IFDIR if directory else stat.S_IFREG) | mode,
            st_uid=uid, st_dev=1, st_ino=len(self.nodes) + 1,
            st_size=len(data), data=data, acl=acl)

    def path(self, path, dir_fd=None):
        if path.startswith("/proc/self/fd/"):
            parts = path.split("/")
            return self.fds[int(parts[4])] + "/" + parts[5]
        if path.startswith("/"):
            return path
        return self.fds[dir_fd].rstrip("/") + "/" + path

    def stat(self, path, *, dir_fd=None, follow_symlinks=True):
        assert follow_symlinks is False
        path = self.path(path, dir_fd)
        if path not in self.nodes:
            raise FileNotFoundError(CANARY)
        return self.nodes[path]

    def open(self, path, flags, *, dir_fd=None):
        path = self.path(path, dir_fd)
        self.opened.append(path)
        if path not in self.nodes:
            raise FileNotFoundError(CANARY)
        node = self.nodes[path]
        assert flags & os.O_NOFOLLOW
        if stat.S_ISLNK(node.st_mode):
            raise OSError(CANARY)
        if flags & os.O_DIRECTORY:
            if not stat.S_ISDIR(node.st_mode):
                raise NotADirectoryError(CANARY)
        else:
            assert path.endswith(("opencode.json", "opencode.jsonc", "settings.json", "settings.local.json")), "credential opened"
        self.next_fd += 1
        self.fds[self.next_fd] = path
        self.offsets[self.next_fd] = 0
        return self.next_fd

    def read(self, fd, size):
        path = self.fds[fd]
        self.reads.append((path, size))
        start = self.offsets[fd]
        self.offsets[fd] += size
        return self.nodes[path].data[start:start + size]

    def listxattr(self, path, *, follow_symlinks=True):
        path = self.fds[path] if isinstance(path, int) else self.path(path)
        return self.nodes[path].acl

    def close(self, fd):
        del self.fds[fd]
        del self.offsets[fd]


class Process:
    def __init__(self, pid=123, name="ollama", *, exe=None, uids=(1000, 1000, 1000), connections=()):
        self.pid = pid
        self.info = dict(pid=pid, name=name, exe=exe or "/bin/" + name,
                         uids=uids, create_time=100.25)
        self.after = None
        self.connections = connections
        self.calls = 0

    def as_dict(self, attrs):
        assert attrs == ATTRS
        self.calls += 1
        return dict(self.after if self.calls > 1 and self.after is not None else self.info)

    def net_connections(self, *, kind):
        assert kind == "tcp"
        if isinstance(self.connections, Exception):
            raise self.connections
        return self.connections


def listen(address, status="LISTEN"):
    return SimpleNamespace(status=status, laddr=(address, 12345))


@pytest.fixture(autouse=True)
def isolated(monkeypatch):
    files = Files()
    files.clock = SimpleNamespace(value=0.0)
    monkeypatch.setattr(collector, "time", SimpleNamespace(
        time=lambda: 200, monotonic=lambda: files.clock.value))
    fake_os = SimpleNamespace(**vars(os))
    for name in ("open", "read", "stat", "close", "listxattr"):
        setattr(fake_os, name, getattr(files, name))
    fake_os.fstat = lambda fd: files.nodes[files.fds[fd]]
    monkeypatch.setattr(collector, "os", fake_os)
    monkeypatch.setattr(collector, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(collector, "_current_context", lambda: (1000, "/home/current"))
    monkeypatch.setattr(collector, "_owner_home", Mock(side_effect={0: "/root", 501: "/home/keith", 502: "/home/other"}.get))
    monkeypatch.setattr(collector.psutil, "process_iter", Mock(return_value=[]))
    monkeypatch.setattr(collector.psutil, "Process", Mock(side_effect=AssertionError("unexpected process access")))
    forbidden = []
    for module, names in ((socket, ("socket", "getaddrinfo", "gethostbyname")),
                          (subprocess, ("Popen", "run", "check_output"))):
        for name in names:
            blocked = Mock(side_effect=AssertionError("active operation"))
            forbidden.append(blocked)
            monkeypatch.setattr(module, name, blocked)
    fake_os.getenv = Mock(side_effect=AssertionError("environment access"))
    fake_os.environ = {}
    fake_os.chmod = Mock(side_effect=AssertionError("policy mutation"))
    fake_os.chown = Mock(side_effect=AssertionError("policy mutation"))
    blocked_open = Mock(side_effect=AssertionError("unbounded file access"))
    monkeypatch.setattr(collector, "open", blocked_open, raising=False)
    yield files
    assert files.fds == {}, "descriptor leak"
    assert collector._DEADLINE.get() is None, "collection deadline leaked"
    for blocked in (*forbidden, fake_os.getenv, fake_os.chmod, fake_os.chown, blocked_open):
        blocked.assert_not_called()


def processes(monkeypatch, *items):
    def iterate(*, attrs):
        assert attrs == ATTRS
        return iter(items)
    monkeypatch.setattr(collector.psutil, "process_iter", iterate)
    monkeypatch.setattr(collector.psutil, "Process", Mock(side_effect={p.pid: p for p in items}.__getitem__))


def collect(tool="Ollama"):
    result = collector.collect_endpoint_technical_evidence([{"tool_name": tool}], observed_at=200)[tool]
    assert validate_technical_evidence(result) == result
    evaluated = evaluate_technical_evidence(result, received_at=200, now=200)
    assert all(item["code"] != "invalid_evidence" for item in evaluated["results"])
    return result


def config(files, value, tool="OpenCode", local=False):
    path = (".config/opencode/opencode.json" if tool == "OpenCode" else
            ".claude/settings.local.json" if local else ".claude/settings.json")
    files.add("/home/current/" + path, json.dumps(value).encode())


def test_exact_inventory_names_no_mutation_or_path_hints(isolated):
    entries = [{"tool_name": name, "install_path": CANARY, "cmdline": CANARY}
               for name in (*collector._IDENTITIES, "ollama", "ClaudeCode", "opencode-malware")]
    before = copy.deepcopy(entries)
    result = collector.collect_endpoint_technical_evidence(entries, observed_at=200)
    assert set(result) == set(collector._IDENTITIES)
    for observation in result.values():
        assert validate_technical_evidence(observation) == observation
    assert entries == before
    assert CANARY not in json.dumps(result)
    assert all(item["command_approval"]["policy"] == "unknown" for item in result.values())


@pytest.mark.parametrize("addresses,scopes", [
    (["127.0.0.1", "::1", "::ffff:127.0.0.1"], ["loopback"]),
    (["0.0.0.0", "::"], ["wildcard"]),
    (["192.0.2.5", "2001:db8::1"], ["non_loopback"]),
    ([], []),
])
def test_listeners_are_exact_local_metadata(monkeypatch, addresses, scopes):
    proc = Process(connections=[listen(a) for a in addresses] + [listen("192.0.2.9", "ESTABLISHED")])
    processes(monkeypatch, proc)
    result = collect()["listener_binding"]
    assert result == dict(collection_status="observed", attribution="exact_process_current_user",
                          processes=[{"pid": 123, "started_at": 100}], binding_scopes=scopes, complete=True)
    assert collector.psutil.Process.call_count == 2
    assert not any(address in json.dumps(result) for address in addresses)


@pytest.mark.parametrize("change", [
    {"exe": "/bin/not-ollama"}, {"uids": (2000, 2000, 2000)}, {"uids": None},
    {"uids": ()}, {"uids": (1000, 0, 1000)}, {"create_time": float("nan")},
])
def test_mismatched_process_is_unknown(monkeypatch, change):
    proc = Process(connections=[listen("0.0.0.0")])
    proc.info.update(change)
    processes(monkeypatch, proc)
    assert collect()["listener_binding"] == collector._listener_empty("ambiguous_identity")


@pytest.mark.parametrize("change", [{"create_time": 101}, {"exe": "/other/ollama"}, {"uids": (2, 2, 2)}])
def test_identity_rechecked_after_connections(monkeypatch, change):
    proc = Process(connections=[listen("0.0.0.0")])
    proc.after = dict(proc.info, **change)
    processes(monkeypatch, proc)
    assert collect()["listener_binding"] == collector._listener_empty("ambiguous_identity")


def test_no_process_is_not_clean_listener_pass():
    assert collect()["listener_binding"] == collector._listener_empty()


@pytest.mark.parametrize("tool,name", [
    ("OpenCode", "opencode"), ("Claude Code", "claude"),
    ("OpenAI Codex", "codex"), ("llama.cpp", "llama-server"),
])
def test_canonical_inventory_names_match_only_exact_binaries(monkeypatch, tool, name):
    processes(monkeypatch, Process(name=name, connections=[listen("::1")]))
    assert collect(tool)["listener_binding"]["complete"] is True
    processes(monkeypatch, Process(name=name + "-helper", connections=[listen("0.0.0.0")]))
    assert collect(tool)["listener_binding"] == collector._listener_empty()


def test_future_start_time_is_unknown(monkeypatch):
    proc = Process()
    proc.info["create_time"] = 201
    processes(monkeypatch, proc)
    assert collect()["listener_binding"] == collector._listener_empty("ambiguous_identity")


def test_partial_process_iterator_failure_preserves_known_scope(monkeypatch):
    proc = Process(connections=[listen("0.0.0.0")])
    processes(monkeypatch, proc)

    def iterate(*, attrs):
        assert attrs == ATTRS
        yield proc
        raise PermissionError(CANARY)

    monkeypatch.setattr(collector.psutil, "process_iter", iterate)
    result = collect()["listener_binding"]
    assert result["binding_scopes"] == ["wildcard"]
    assert result["complete"] is False


def test_permission_failure_does_not_earn_pass_and_partial_preserves_flags(monkeypatch):
    denied = Process(pid=124, connections=collector.psutil.AccessDenied(124))
    processes(monkeypatch, denied)
    assert collect()["listener_binding"] == collector._listener_empty("access_denied")
    known = Process(connections=[listen("0.0.0.0")])
    processes(monkeypatch, known, denied)
    result = collect()["listener_binding"]
    assert result["collection_status"] == "observed"
    assert result["binding_scopes"] == ["wildcard"]
    assert result["complete"] is False


def test_bound_process_count_and_incomplete_enumeration(monkeypatch):
    processes(monkeypatch, *(Process(pid=i) for i in range(1, 19)))
    result = collect()["listener_binding"]
    assert len(result["processes"]) == 16
    assert result["complete"] is False


def test_bad_address_never_dns_and_preserves_known_flags(monkeypatch):
    processes(monkeypatch, Process(connections=[listen("0.0.0.0"), listen(CANARY)]))
    result = collect()["listener_binding"]
    assert result["binding_scopes"] == ["wildcard"]
    assert result["complete"] is False


def test_missing_windows_identity_never_guessed(monkeypatch):
    monkeypatch.setattr(collector, "_current_context", lambda: (None, None))
    assert collect()["listener_binding"] == collector._listener_empty("ambiguous_identity")
    collector.psutil.process_iter.assert_not_called()


@pytest.mark.parametrize("mode,home_mode,acl,owner,readable", [
    (0o600, 0o700, (), True, False),
    (0o644, 0o755, (), False, True),
    (0o644, 0o700, (), False, False),
    (0o600, 0o700, ("system.posix_acl_access",), None, None),
])
def test_credentials_stat_and_acl_only(isolated, mode, home_mode, acl, owner, readable):
    isolated.nodes["/home/current"].st_mode = stat.S_IFDIR | home_mode
    isolated.add("/home/current/.codex", directory=True, mode=0o755)
    isolated.add("/home/current/.codex/auth.json", CANARY.encode(), mode=mode, acl=acl)
    result = collect("OpenAI Codex")["credential_permissions"]
    assert result["collection_status"] == "observed"
    assert result["files_checked"] == 1
    assert result["context_matches"] is True
    assert result["owner_only"] is owner
    assert result["other_readable"] is readable
    assert not isolated.reads
    assert not any(path.endswith("auth.json") for path in isolated.opened)


@pytest.mark.parametrize("platform", ["darwin", "win32"])
def test_unsupported_acls_never_positive_or_adverse(isolated, monkeypatch, platform):
    isolated.add("/home/current/.codex/auth.json", mode=0o644)
    monkeypatch.setattr(collector, "sys", SimpleNamespace(platform=platform))
    result = collect("OpenAI Codex")["credential_permissions"]
    assert result["acl_evaluated"] is False
    assert result["owner_only"] is result["other_readable"] is None


def test_acl_failure_is_unknown_not_owner_protection(isolated, monkeypatch, caplog):
    isolated.add("/home/current/.codex/auth.json", mode=0o600)
    monkeypatch.setattr(collector.os, "listxattr", Mock(side_effect=PermissionError(CANARY)))
    result = collect("OpenAI Codex")["credential_permissions"]
    assert result["acl_evaluated"] is False
    assert result["owner_only"] is result["other_readable"] is None
    assert CANARY not in json.dumps(result) + caplog.text


@pytest.mark.parametrize("target", ["/home/current", "/home/current/.codex", "/home/current/.codex/auth.json"])
def test_foreign_owner_context_is_unknown(isolated, target):
    isolated.add("/home/current/.codex/auth.json", mode=0o644)
    isolated.nodes[target].st_uid = 2000
    result = collect("OpenAI Codex")["credential_permissions"]
    assert result["collection_status"] != "observed"
    assert result["context_matches"] is False


@pytest.mark.parametrize("target", ["/home/current", "/home/current/.codex", "/home/current/.codex/auth.json"])
def test_symlink_file_or_parent_never_followed(isolated, target):
    isolated.add("/home/current/.codex/auth.json", CANARY.encode())
    isolated.nodes[target].st_mode = stat.S_IFLNK | 0o777
    result = collect("OpenAI Codex")["credential_permissions"]
    assert result["collection_status"] != "observed"
    assert result["owner_only"] is result["other_readable"] is None
    assert not isolated.reads


@pytest.mark.parametrize("tool,value,policy", [
    ("OpenCode", {"permission": {"bash": "allow"}}, "broad_allow"),
    ("OpenCode", {"permission": {"bash": ["*"]}}, "broad_allow"),
    ("OpenCode", {"permission": {"bash": "ask"}}, "approval_required"),
    ("OpenCode", {"permission": {"bash": "deny"}}, "deny"),
    ("OpenCode", {"permission": {"bash": "allow", "*": "deny"}}, "unknown"),
    ("OpenCode", {"permission": {"bash": {"*": "allow"}}}, "unknown"),
    ("Claude Code", {"permissions": {"defaultMode": "bypassPermissions"}}, "broad_allow"),
    ("Claude Code", {"defaultMode": "bypassPermissions"}, "broad_allow"),
    ("Claude Code", {"permissions": {"allow": ["Bash(*)"]}}, "broad_allow"),
    ("Claude Code", {"permissions": {"ask": ["Bash(*)"]}}, "approval_required"),
    ("Claude Code", {"permissions": {"deny": ["Bash(*)"]}}, "deny"),
    ("Claude Code", {"permissions": {"allow": ["Bash(git:*)"]}}, "unknown"),
    ("Claude Code", {"permissions": {"allow": ["Bash(*)"], "deny": ["Bash(rm:*)"]}}, "unknown"),
    ("Claude Code", {"defaultMode": "bypassPermissions", "permissions": {"defaultMode": "default"}}, "unknown"),
    ("Claude Code", {"defaultMode": "invented"}, "unknown"),
    ("OpenCode", {"model": CANARY}, "unknown"),
    ("Claude Code", {}, "unknown"),
])
def test_supported_permission_fields_only(isolated, tool, value, policy):
    config(isolated, value, tool)
    result = collect(tool)["command_approval"]
    assert result["policy"] == policy
    assert result["complete"] is (policy != "unknown")
    assert CANARY not in json.dumps(result)


@pytest.mark.parametrize("effects,policy", [
    (["allow"], "broad_allow"), (["ask"], "approval_required"), (["deny"], "deny"),
    (["allow", "deny"], "deny"), (["deny", "allow"], "broad_allow"),
    (["allow", "ask"], "approval_required"), (["ask", "allow"], "broad_allow"),
    (["deny", "ask"], "approval_required"),
    (["allow", "ask", "allow"], "broad_allow"),
    (["deny", "ask", "allow", "deny"], "deny"),
])
def test_ordered_opencode_v2_rules(isolated, effects, policy):
    config(isolated, {"permissions": [{"action": "shell", "resource": "*", "effect": effect}
                                      for effect in effects]})
    assert collect("OpenCode")["command_approval"]["policy"] == policy


@pytest.mark.parametrize("effect,policy", [
    ("allow", "broad_allow"), ("ask", "approval_required"), ("deny", "deny"),
])
@pytest.mark.parametrize("action", ["shell", "*", "sh*", "s?ell", "?hell", "*ell", "**", "s*h?l*"])
def test_opencode_v2_matching_action_patterns_override_globally(isolated, action, effect, policy):
    config(isolated, {"permissions": [
        {"action": "shell", "resource": "*", "effect": "deny"},
        {"action": action, "resource": "*", "effect": effect},
    ]})
    result = collect("OpenCode")["command_approval"]
    assert result["policy"] == policy
    assert result["complete"] is True


@pytest.mark.parametrize("action", ["shell", "sh*", "s?ell", "*"])
@pytest.mark.parametrize("last_effect,policy", [
    (None, "unknown"), ("allow", "broad_allow"),
    ("ask", "approval_required"), ("deny", "deny"),
])
def test_opencode_v2_narrow_rules_unknown_until_later_global(isolated, action, last_effect, policy):
    rules = [
        {"action": "shell", "resource": "*", "effect": "deny"},
        {"action": action, "resource": "git status *", "effect": "allow"},
    ]
    if last_effect is not None:
        rules.append({"action": "*", "resource": "*", "effect": last_effect})
    config(isolated, {"permissions": rules})
    result = collect("OpenCode")["command_approval"]
    assert result["policy"] == policy
    assert result["complete"] is (policy != "unknown")


@pytest.mark.parametrize("action", ["read", "read*", "shell?", "Shell", "[s]hell", "s[he]ll", "[!x]*"])
def test_opencode_v2_unrelated_actions_and_literal_brackets_do_not_match(isolated, action):
    config(isolated, {"permissions": [
        {"action": "shell", "resource": "*", "effect": "ask"},
        {"action": action, "resource": "*", "effect": "allow"},
    ]})
    assert collect("OpenCode")["command_approval"]["policy"] == "approval_required"


@pytest.mark.parametrize("rules", [[], [{"action": "read", "resource": "*", "effect": "deny"}]])
def test_opencode_v2_no_matching_rules_never_infers_brand_default(isolated, rules):
    config(isolated, {"permissions": rules})
    result = collect("OpenCode")["command_approval"]
    assert result["policy"] == "unknown"
    assert result["complete"] is False


def test_conflicting_user_files_unknown(isolated):
    config(isolated, {"permissions": {"allow": ["Bash(*)"]}}, "Claude Code")
    config(isolated, {"permissions": {"deny": ["Bash(*)"]}}, "Claude Code", local=True)
    result = collect("Claude Code")["command_approval"]
    assert result["policy"] == "unknown"
    assert result["complete"] is False


def test_command_config_symlink_and_permission_failure_are_unknown(isolated, monkeypatch, caplog):
    config(isolated, {"permission": {"bash": "allow"}})
    isolated.nodes["/home/current/.config"].st_mode = stat.S_IFLNK | 0o777
    assert collect("OpenCode")["command_approval"]["policy"] == "unknown"
    monkeypatch.setattr(collector.os, "open", Mock(side_effect=PermissionError(CANARY)))
    result = collect("OpenCode")
    assert result["command_approval"]["collection_status"] == "access_denied"
    assert CANARY not in json.dumps(result) + caplog.text


@pytest.mark.parametrize("data", [
    b'{"permission":{"bash":"allow","bash":"deny"}}',
    b'{"permission":{"bash":"allow"},"permission":{"bash":"deny"}}',
    b'{// comment\n "permission":{"bash":"allow"}}',
    b'{"permission":{"bash":"allow"},}', b'[]', b'NaN', b'\xff',
    b'{"permissions":[{"action":"shell","resource":"*","effect":"allow","condition":true}]}',
])
def test_invalid_json_or_schema_unknown(isolated, data):
    isolated.add("/home/current/.config/opencode/opencode.json", data)
    result = collect("OpenCode")["command_approval"]
    assert result["collection_status"] == "invalid_configuration"
    assert result["policy"] == "unknown"
    assert result["complete"] is False


@pytest.mark.parametrize("extension", ["json", "jsonc"])
def test_oversized_config_not_read(isolated, extension):
    isolated.add("/home/current/.config/opencode/opencode." + extension, b"x" * (collector._MAX_CONFIG + 1))
    assert collect("OpenCode")["command_approval"]["collection_status"] == "invalid_configuration"
    assert not isolated.reads


@pytest.mark.parametrize("text", [
    '{// before\n "permission": {"bash": "allow",}, /* after */}',
    '{"permission":{"bash":["*",],},}// final comment',
    '{/* stars ** and slash / */"permission":{"bash":"allow"},}',
    '{"permission":{"bash":"allow"}, "values":[true,false,null,1,"x",{},[],],}',
])
def test_jsonc_comments_and_trailing_commas(isolated, text):
    isolated.add("/home/current/.config/opencode/opencode.jsonc", text.encode())
    result = collect("OpenCode")["command_approval"]
    assert result["policy"] == "broad_allow"
    assert result["complete"] is True


def test_jsonc_strings_urls_and_escaped_quotes_are_preserved(isolated, caplog):
    value = {
        "url": "https://example.invalid/a//b?q=/*literal*/,}",
        "quoted": 'escaped quote: " // not comment; backslash: \\ then /* not comment */',
        "commas": [",}", ",]", '\\"//', '\\\\"/*'],
        "permission": {"bash": "allow"},
        "private": CANARY,
    }
    text = "/* leading */" + json.dumps(value) + "// trailing\n"
    assert json.loads(collector._strip_jsonc(text)) == value
    isolated.add("/home/current/.config/opencode/opencode.jsonc", text.encode())
    result = collect("OpenCode")
    assert result["command_approval"]["policy"] == "broad_allow"
    assert CANARY not in json.dumps(result) + caplog.text


@pytest.mark.parametrize("text", [
    '{"permission":{"bash":"allow"}, /* unterminated',
    '{"permission":{"bash":"allow"}, "x":"unterminated // }',
    '{"permission":{"bash":"allow"}, "x":"escaped end\\"}',
    '{"permission":{"bash":"allow"}, "x":[,],}',
    '{"permission":{"bash":"allow"}, "x":[1,,],}',
    '{"permission":{"bash":"allow"}, "x":tr/* split token */ue}',
    '{"permission":{"bash":"allow"}, "x":1 2,}',
    '{"permission":{"bash":"allow"}, "x":NaN,}',
    '{"permission":{"bash":"allow", /* duplicate */ "bash":"deny",},}',
    '{"permission":{"bash":"allow"},"permiss\\u0069on":{"bash":"deny"},}',
    '{"permission":{"bash":"allow"}, "x":"raw\nnewline"}',
    '{"permission":{"bash":"allow"}, "x":/* nested /* */ */,}',
])
def test_malformed_jsonc_remains_unknown(isolated, text, caplog):
    isolated.add("/home/current/.config/opencode/opencode.jsonc", text.encode())
    result = collect("OpenCode")
    assert result["command_approval"]["collection_status"] == "invalid_configuration"
    assert result["command_approval"]["policy"] == "unknown"
    assert result["command_approval"]["complete"] is False
    assert CANARY not in json.dumps(result) + caplog.text


def test_jsonc_128k_adversarial_lexing_is_linear(isolated):
    class CountedText(str):
        accesses = 0

        def __getitem__(self, key):
            self.accesses += 1
            return super().__getitem__(key)

    prefix = '{"permission":{"bash":"allow",},"url":"https://example.invalid/a//b",/*'
    suffix = '*/}'
    length = collector._MAX_CONFIG - len(prefix) - len(suffix)
    padding = ('* * / / " \\ ' * (length // 12 + 1))[:length]
    text = CountedText(prefix + padding + suffix)
    assert len(text) == collector._MAX_CONFIG
    parsed = json.loads(collector._strip_jsonc(text))
    assert parsed["url"] == "https://example.invalid/a//b"
    assert text.accesses < 6 * len(text)
    isolated.add("/home/current/.config/opencode/opencode.jsonc", text.encode())
    assert collect("OpenCode")["command_approval"]["policy"] == "broad_allow"


def test_jsonc_many_small_comments_and_commas_at_limit(isolated):
    prefix = '{"permission":{"bash":"allow"},"x":['
    suffix = ']}'
    item = '0,/**/'
    count = (collector._MAX_CONFIG - len(prefix) - len(suffix)) // len(item)
    text = prefix + item * count + suffix
    text += " " * (collector._MAX_CONFIG - len(text))
    isolated.add("/home/current/.config/opencode/opencode.jsonc", text.encode())
    assert collect("OpenCode")["command_approval"]["policy"] == "broad_allow"


def test_conflicting_json_and_jsonc_unknown(isolated):
    config(isolated, {"permission": {"bash": "deny"}})
    isolated.add("/home/current/.config/opencode/opencode.jsonc", b'{"permission":{"bash":"allow",},}')
    result = collect("OpenCode")["command_approval"]
    assert result["policy"] == "unknown"
    assert result["complete"] is False


def root_context(monkeypatch, files):
    monkeypatch.setattr(collector, "_current_context", lambda: (0, "/root"))
    files.add("/root", directory=True, uid=0, mode=0o700)


def owner_files(files, *, uid=501, home="/home/keith", policy="allow"):
    files.add(home, directory=True, uid=uid, mode=0o755)
    files.add(home + "/.config/opencode/opencode.jsonc",
              ('{"permission":{"bash":"' + policy + '",},}').encode(), uid=uid)
    files.add(home + "/.local/share/opencode/auth.json", CANARY.encode(), uid=uid)


def test_root_collects_unique_stable_process_owner_only(isolated, monkeypatch, caplog):
    root_context(monkeypatch, isolated)
    owner_files(isolated)
    owner_files(isolated, uid=502, home="/home/other", policy="deny")
    processes(monkeypatch, Process(name="opencode", uids=(501, 501, 501), connections=[listen("::1")]))
    result = collect("OpenCode")
    assert result["listener_binding"]["attribution"] == "exact_process_owner"
    assert result["listener_binding"]["complete"] is True
    assert result["command_approval"]["policy"] == "broad_allow"
    assert result["credential_permissions"]["owner_only"] is True
    collector._owner_home.assert_called_once_with(501)
    assert not any(path.startswith(("/root", "/home/other")) for path in isolated.opened)
    assert not any(path.endswith("auth.json") for path in isolated.opened)
    serialized = json.dumps(result) + caplog.text
    assert not any(value in serialized for value in (CANARY, "/home/keith", "/root", '"uid"', '"uids"'))


@pytest.mark.parametrize("owners,attribution", [
    ((0, 0), "exact_process_current_user"),
    ((501, 501), "exact_process_owner"),
    ((501, 502), "exact_process_owner"),
    ((0, 501), "exact_process_owner"),
])
def test_root_owner_aggregation_never_guesses_file_context(isolated, monkeypatch, owners, attribution):
    root_context(monkeypatch, isolated)
    owner_files(isolated, uid=0, home="/root")
    owner_files(isolated)
    owner_files(isolated, uid=502, home="/home/other")
    processes(monkeypatch, *(Process(pid=123 + i, name="opencode", uids=(owner,) * 3,
                                    connections=[listen("0.0.0.0" if i else "::1")])
                            for i, owner in enumerate(owners)))
    result = collect("OpenCode")
    assert result["listener_binding"]["attribution"] == attribution
    assert result["listener_binding"]["binding_scopes"] == ["loopback", "wildcard"]
    if len(set(owners)) == 1:
        assert result["command_approval"]["policy"] == "broad_allow"
        collector._owner_home.assert_called_once_with(owners[0])
    else:
        assert result["command_approval"]["collection_status"] == "ambiguous_identity"
        assert result["credential_permissions"]["collection_status"] == "ambiguous_identity"
        assert isolated.opened == []
        collector._owner_home.assert_not_called()


@pytest.mark.parametrize("home", ["/root", "/var/root"])
@pytest.mark.parametrize("tool,name", [("OpenCode", "opencode"), ("Claude Code", "claude")])
def test_root_installed_only_controls_unknown_until_root_process_matched(isolated, monkeypatch, home, tool, name):
    root_context(monkeypatch, isolated)
    monkeypatch.setattr(collector, "_current_context", lambda: (0, home))
    monkeypatch.setattr(collector, "_owner_home", Mock(return_value=home))
    owner_files(isolated, uid=0, home=home, policy="ask")
    isolated.add(home + "/.claude/settings.json", b'{"permissions":{"ask":["Bash(*)"]}}', uid=0)
    isolated.add(home + "/.claude/.credentials.json", CANARY.encode(), uid=0)
    owner_files(isolated)
    result = collect(tool)
    assert result["command_approval"]["collection_status"] == "ambiguous_identity"
    assert result["command_approval"]["policy"] == "unknown"
    assert result["credential_permissions"]["collection_status"] == "ambiguous_identity"
    assert result["listener_binding"] == collector._listener_empty()
    assessment = evaluate_technical_evidence(result, received_at=200, now=200)
    assert assessment["status"] == "NotAssessed"
    assert assessment["score"] is None
    assert all(check["status"] == "unknown" for check in assessment["results"])
    collector._owner_home.assert_not_called()
    assert isolated.opened == []

    processes(monkeypatch, Process(name=name, uids=(0,) * 3, connections=[listen("::1")]))
    result = collect(tool)
    assert result["listener_binding"]["attribution"] == "exact_process_current_user"
    assert result["command_approval"]["policy"] == "approval_required"
    assert result["credential_permissions"]["owner_only"] is True
    assert evaluate_technical_evidence(result, received_at=200, now=200)["status"] == "NoFindingsObserved"
    collector._owner_home.assert_called_once_with(0)
    assert not any(path.startswith("/home/keith") for path in isolated.opened)


def test_root_denied_network_is_unknown_but_stable_owner_context_known(isolated, monkeypatch):
    root_context(monkeypatch, isolated)
    owner_files(isolated)
    processes(monkeypatch, Process(name="opencode", uids=(501,) * 3,
                                  connections=collector.psutil.AccessDenied(123)))
    result = collect("OpenCode")
    assert result["listener_binding"] == collector._listener_empty("access_denied")
    assert result["command_approval"]["policy"] == "broad_allow"
    assert collector.psutil.Process.call_count == 2


def test_root_denied_foreign_process_preserves_scope_not_owner_guess(isolated, monkeypatch):
    root_context(monkeypatch, isolated)
    owner_files(isolated, uid=0, home="/root")
    processes(monkeypatch,
              Process(name="opencode", uids=(0,) * 3, connections=[listen("0.0.0.0")]),
              Process(pid=124, name="opencode", uids=(501,) * 3, connections=PermissionError(CANARY)))
    result = collect("OpenCode")
    assert result["listener_binding"]["attribution"] == "exact_process_owner"
    assert result["listener_binding"]["binding_scopes"] == ["wildcard"]
    assert result["listener_binding"]["complete"] is False
    assert result["command_approval"]["collection_status"] == "ambiguous_identity"
    assert isolated.opened == []


def test_root_contexts_are_independent_per_canonical_tool(isolated, monkeypatch):
    root_context(monkeypatch, isolated)
    owner_files(isolated)
    isolated.add("/home/other/.claude/settings.json",
                 b'{"permissions":{"defaultMode":"bypassPermissions"}}', uid=502)
    processes(monkeypatch, Process(name="opencode", uids=(501,) * 3),
              Process(pid=124, name="claude", uids=(502,) * 3))
    result = collector.collect_endpoint_technical_evidence(
        [{"tool_name": "OpenCode"}, {"tool_name": "Claude Code"}], observed_at=200)
    for observation in result.values():
        assert validate_technical_evidence(observation) == observation
        assert observation["command_approval"]["policy"] == "broad_allow"
        assert observation["listener_binding"]["attribution"] == "exact_process_owner"
    assert {call.args[0] for call in collector._owner_home.call_args_list} == {501, 502}


def test_root_incomplete_enumeration_never_selects_partial_owner(isolated, monkeypatch):
    root_context(monkeypatch, isolated)
    owner_files(isolated)
    proc = Process(name="opencode", uids=(501,) * 3, connections=[listen("::1")])
    processes(monkeypatch, proc)

    def iterate(*, attrs):
        assert attrs == ATTRS
        yield proc
        raise PermissionError(CANARY)

    monkeypatch.setattr(collector.psutil, "process_iter", iterate)
    result = collect("OpenCode")
    assert result["listener_binding"]["binding_scopes"] == ["loopback"]
    assert result["listener_binding"]["complete"] is False
    assert result["command_approval"]["collection_status"] == "ambiguous_identity"
    assert isolated.opened == []


def test_root_owner_lookup_failure_never_uses_agent_home(isolated, monkeypatch, caplog):
    root_context(monkeypatch, isolated)
    owner_files(isolated, uid=0, home="/root")
    processes(monkeypatch, Process(name="opencode", uids=(501,) * 3))
    monkeypatch.setattr(collector, "_owner_home", lambda uid: None)
    result = collect("OpenCode")
    assert result["listener_binding"]["attribution"] == "exact_process_owner"
    assert result["command_approval"]["collection_status"] == "ambiguous_identity"
    assert result["credential_permissions"]["collection_status"] == "ambiguous_identity"
    assert isolated.opened == []
    assert CANARY not in json.dumps(result) + caplog.text


def test_root_process_limit_also_bounds_denied_processes(isolated, monkeypatch):
    root_context(monkeypatch, isolated)
    items = [Process(pid=i, name="opencode", uids=(501,) * 3,
                     connections=PermissionError(CANARY)) for i in range(1, 19)]
    processes(monkeypatch, *items)
    result = collect("OpenCode")
    assert result["listener_binding"] == collector._listener_empty("access_denied")
    assert result["command_approval"]["collection_status"] == "ambiguous_identity"
    assert all(proc.calls == 1 for proc in items[16:])
    assert isolated.opened == []


@pytest.mark.parametrize("change", [
    {"uids": None}, {"uids": (501, 0, 501)}, {"uids": (-1, -1, -1)},
    {"create_time": None}, {"exe": "/bin/Claude"},
])
def test_root_unresolved_identity_never_falls_back_to_agent_home(isolated, monkeypatch, change):
    root_context(monkeypatch, isolated)
    owner_files(isolated, uid=0, home="/root")
    proc = Process(name="opencode", uids=(501,) * 3)
    proc.info.update(change)
    processes(monkeypatch, proc)
    result = collect("OpenCode")
    assert result["listener_binding"]["complete"] is False
    assert result["command_approval"]["collection_status"] == "ambiguous_identity"
    assert result["credential_permissions"]["context_matches"] is False
    assert isolated.opened == []


@pytest.mark.parametrize("change", [{"uids": (502,) * 3}, {"create_time": 101}])
def test_root_reused_pid_never_selects_home(isolated, monkeypatch, change):
    root_context(monkeypatch, isolated)
    proc = Process(name="opencode", uids=(501,) * 3, connections=[listen("0.0.0.0")])
    proc.after = dict(proc.info, **change)
    processes(monkeypatch, proc)
    result = collect("OpenCode")
    assert result["listener_binding"] == collector._listener_empty("ambiguous_identity")
    assert result["command_approval"]["collection_status"] == "ambiguous_identity"
    collector._owner_home.assert_not_called()
    assert isolated.opened == []


def test_nonroot_never_inspects_foreign_owner_home(isolated, monkeypatch):
    config(isolated, {"permission": {"bash": "ask"}})
    owner_files(isolated)
    processes(monkeypatch, Process(name="opencode", uids=(501,) * 3))
    result = collect("OpenCode")
    assert result["listener_binding"] == collector._listener_empty("ambiguous_identity")
    assert result["command_approval"]["policy"] == "approval_required"
    collector._owner_home.assert_not_called()
    assert not any(path.startswith("/home/keith") for path in isolated.opened)


def test_root_desktop_claude_name_is_not_cli_identity(isolated, monkeypatch):
    root_context(monkeypatch, isolated)
    isolated.add("/home/keith/.claude/settings.json",
                 b'{"permissions":{"defaultMode":"bypassPermissions"}}', uid=501)
    processes(monkeypatch, Process(name="Claude", uids=(501,) * 3, connections=[listen("0.0.0.0")]))
    result = collect("Claude Code")
    assert result["listener_binding"] == collector._listener_empty()
    assert result["command_approval"]["policy"] == "unknown"
    collector._owner_home.assert_not_called()
    assert not any(path.startswith("/home/keith") for path in isolated.opened)


@pytest.mark.parametrize("records", [
    (SimpleNamespace(pw_uid=501, pw_dir="/home/keith"), SimpleNamespace(pw_uid=501, pw_dir="/home/keith")),
    (SimpleNamespace(pw_uid=501, pw_dir="/home/keith"), SimpleNamespace(pw_uid=501, pw_dir="/home/other")),
    (SimpleNamespace(pw_uid=502, pw_dir="/home/keith"), SimpleNamespace(pw_uid=502, pw_dir="/home/keith")),
    (SimpleNamespace(pw_uid=501, pw_dir="relative"), SimpleNamespace(pw_uid=501, pw_dir="relative")),
])
def test_passwd_resolution_is_stable_and_exact(monkeypatch, records):
    import sys
    getpwuid = Mock(side_effect=records)
    monkeypatch.setitem(sys.modules, "pwd", SimpleNamespace(getpwuid=getpwuid))
    home = RESOLVE_OWNER_HOME(501)
    assert home == ("/home/keith" if records[0] == records[1] and records[0].pw_uid == 501
                    and records[0].pw_dir.startswith("/") else None)
    assert getpwuid.call_count == 2
    collect()


@pytest.mark.parametrize("home", ["/home/keith/", "/home/keith///", "/home/keith/../other/", "/home//keith/"])
def test_passwd_home_strips_only_trailing_separators(isolated, monkeypatch, home):
    import sys
    root_context(monkeypatch, isolated)
    owner_files(isolated)
    record = SimpleNamespace(pw_uid=501, pw_dir=home)
    monkeypatch.setitem(sys.modules, "pwd", SimpleNamespace(getpwuid=Mock(return_value=record)))
    monkeypatch.setattr(collector, "_owner_home", RESOLVE_OWNER_HOME)
    assert collector._owner_home(501) == home.rstrip("/")
    processes(monkeypatch, Process(name="opencode", uids=(501,) * 3))
    result = collect("OpenCode")
    if home.startswith("/home/keith/..") or "//" in home.rstrip("/"):
        assert result["command_approval"]["policy"] == "unknown"
        assert result["credential_permissions"]["context_matches"] is False
        assert isolated.opened == []
    else:
        assert result["command_approval"]["policy"] == "broad_allow"
        assert result["credential_permissions"]["owner_only"] is True


@pytest.mark.parametrize("address", ["0.0.0.0", "::1"])
@pytest.mark.parametrize("root", [False, True])
def test_soft_budget_enumeration_expiry_preserves_only_partial_facts(isolated, monkeypatch, address, root):
    if root:
        root_context(monkeypatch, isolated)
        owner_files(isolated)
    proc = Process(name="opencode", uids=((501,) * 3 if root else (1000,) * 3),
                   connections=[listen(address)])
    skipped = Process(pid=124, name="opencode", uids=proc.info["uids"])
    processes(monkeypatch, proc, skipped)

    def iterate(*, attrs):
        assert attrs == ATTRS
        yield proc
        isolated.clock.value = collector._SOFT_BUDGET_SECONDS
        yield skipped

    monkeypatch.setattr(collector.psutil, "process_iter", iterate)
    result = collect("OpenCode")
    listener = result["listener_binding"]
    assert listener["processes"] == [{"pid": 123, "started_at": 100}]
    assert listener["binding_scopes"] == ["wildcard" if address == "0.0.0.0" else "loopback"]
    assert listener["complete"] is False
    assert skipped.calls == 0
    assert result["command_approval"]["policy"] == "unknown"
    assert result["credential_permissions"]["owner_only"] is None
    if root:
        assert result["command_approval"]["collection_status"] == "ambiguous_identity"
        collector._owner_home.assert_not_called()
    assessment = evaluate_technical_evidence(result, received_at=200, now=200)
    assert all(check["status"] != "pass" for check in assessment["results"])
    assert assessment["score"] == (40 if address == "0.0.0.0" else None)
    assert isolated.opened == []


def test_soft_budget_expiry_before_first_pid_is_neutral(isolated, monkeypatch):
    def context():
        isolated.clock.value = collector._SOFT_BUDGET_SECONDS
        return 1000, "/home/current"

    monkeypatch.setattr(collector, "_current_context", context)
    result = collect("OpenCode")
    assert result["listener_binding"] == collector._listener_empty("collection_failed")
    assert result["credential_permissions"]["collection_status"] == "collection_failed"
    assert result["command_approval"]["collection_status"] == "collection_failed"
    collector.psutil.process_iter.assert_not_called()
    assert isolated.opened == []


def test_soft_budget_checks_before_socket_call(isolated, monkeypatch):
    proc = Process()
    processes(monkeypatch, proc)
    original = proc.as_dict

    def identity(*, attrs):
        info = original(attrs)
        isolated.clock.value = collector._SOFT_BUDGET_SECONDS
        return info

    proc.as_dict = identity
    proc.net_connections = Mock(side_effect=AssertionError("late socket collection"))
    result = collect()
    assert result["listener_binding"] == collector._listener_empty("collection_failed")
    proc.net_connections.assert_not_called()


def test_soft_budget_socket_call_can_finish_but_never_claims_complete(isolated, monkeypatch):
    proc = Process()

    def slow_connections(*, kind):
        assert kind == "tcp"
        isolated.clock.value = collector._SOFT_BUDGET_SECONDS + 100
        return [listen("0.0.0.0")]

    proc.net_connections = slow_connections
    processes(monkeypatch, proc)
    result = collect()["listener_binding"]
    assert result["binding_scopes"] == ["wildcard"]
    assert result["complete"] is False
    assert proc.calls == 2  # Finish the identity bracket; no hard syscall preemption.


def test_soft_budget_before_config_preserves_three_argument_helpers(isolated, monkeypatch):
    config(isolated, {"permission": {"bash": "ask"}})
    original = collector._command

    def command(tool, uid, home):
        isolated.clock.value = collector._SOFT_BUDGET_SECONDS
        return original(tool, uid, home)

    monkeypatch.setattr(collector, "_command", command)
    result = collect("OpenCode")
    assert result["command_approval"]["collection_status"] == "collection_failed"
    assert result["command_approval"]["configuration_scope"] == "unknown"
    assert not isolated.reads
    assert not any(path.endswith("opencode.json") for path in isolated.opened)


@pytest.mark.parametrize("expire_after_read", [1, 2])
def test_soft_budget_during_config_chunks_cannot_create_pass(isolated, monkeypatch, expire_after_read):
    config(isolated, {"permission": {"bash": "ask"}, "padding": " " * 16000})
    original = isolated.read
    calls = 0

    def read(fd, size):
        nonlocal calls
        result = original(fd, size)
        calls += 1
        if calls == expire_after_read:
            isolated.clock.value = collector._SOFT_BUDGET_SECONDS
        return result

    monkeypatch.setattr(collector.os, "read", read)
    result = collect("OpenCode")
    assert calls == expire_after_read
    assert result["command_approval"] == {
        "collection_status": "collection_failed", "policy": "unknown",
        "configuration_scope": "unknown", "complete": False}
    assert isolated.fds == {}
    assessment = evaluate_technical_evidence(result, received_at=200, now=200)
    assert all(check["status"] == "unknown" for check in assessment["results"])
    assert assessment["score"] is None


def test_soft_budget_before_json_decode_drops_parsed_control(isolated, monkeypatch):
    isolated.add("/home/current/.config/opencode/opencode.jsonc", b'{"permission":{"bash":"ask",},}')
    original = collector._strip_jsonc

    def strip(text):
        result = original(text)
        isolated.clock.value = collector._SOFT_BUDGET_SECONDS
        return result

    loads = Mock(side_effect=AssertionError("late JSON decode"))
    monkeypatch.setattr(collector, "_strip_jsonc", strip)
    monkeypatch.setattr(collector, "json", SimpleNamespace(loads=loads))
    result = collect("OpenCode")
    assert result["command_approval"]["collection_status"] == "collection_failed"
    loads.assert_not_called()
    assert isolated.fds == {}


def test_soft_budget_mid_metadata_closes_ancestors(isolated, monkeypatch):
    isolated.add("/home/current/.codex/auth.json", mode=0o600)
    original = isolated.open

    def open_directory(path, flags, *, dir_fd=None):
        fd = original(path, flags, dir_fd=dir_fd)
        isolated.clock.value = collector._SOFT_BUDGET_SECONDS
        return fd

    monkeypatch.setattr(collector.os, "open", open_directory)
    result = collect("OpenAI Codex")
    assert result["credential_permissions"]["collection_status"] == "collection_failed"
    assert result["credential_permissions"]["owner_only"] is None
    assert isolated.fds == {}
    assert not isolated.reads


def test_soft_budget_resets_after_expired_collection(isolated, monkeypatch):
    config(isolated, {"permission": {"bash": "ask"}})
    original = isolated.read

    def read(fd, size):
        data = original(fd, size)
        isolated.clock.value += collector._SOFT_BUDGET_SECONDS
        return data

    monkeypatch.setattr(collector.os, "read", read)
    assert collect("OpenCode")["command_approval"]["policy"] == "unknown"
    assert collector._DEADLINE.get() is None
    monkeypatch.setattr(collector.os, "read", original)
    assert collect("OpenCode")["command_approval"]["policy"] == "approval_required"


def test_growing_config_read_is_bounded(isolated, monkeypatch):
    config(isolated, {"permission": {"bash": "allow"}})
    total = 0

    def growing_read(fd, size):
        nonlocal total
        total += size
        return b" " * size

    monkeypatch.setattr(collector.os, "read", growing_read)
    result = collect("OpenCode")["command_approval"]
    assert result["collection_status"] == "invalid_configuration"
    assert total == collector._MAX_CONFIG + 1


def test_collected_adverse_facts_reach_engine_without_raw_data(isolated, monkeypatch):
    config(isolated, {"permissions": [{"action": "*", "resource": "*", "effect": "allow"}]})
    processes(monkeypatch, Process(name="opencode", connections=[listen("192.0.2.5")]))
    result = collect("OpenCode")
    assessment = evaluate_technical_evidence(result, received_at=200, now=200)
    assert assessment["status"] == "FindingsObserved"
    assert assessment["score"] == 40
    assert assessment["coverage"]["evaluated"] == 2
    assert "192.0.2.5" not in json.dumps(result) + json.dumps(assessment)


def test_unknown_observation_does_not_become_engine_pass():
    assessment = evaluate_technical_evidence(collect(), received_at=200, now=200)
    assert assessment["status"] == "NotAssessed"
    assert assessment["score"] is None
    assert assessment["coverage"]["evaluated"] == 0


def test_privacy_on_exceptions_and_process_presence_not_oversight(monkeypatch, caplog):
    processes(monkeypatch, Process(name="claude", connections=PermissionError(CANARY)))
    result = collect("Claude Code")
    assert result["command_approval"]["policy"] == "unknown"
    assert CANARY not in json.dumps(result) + caplog.text


def test_strict_observation_shape_and_available_validator():
    result = collect()
    assert set(result) == {"schema_version", "observed_at", "listener_binding", "credential_permissions", "command_approval"}
    assert set(result["listener_binding"]) == {"collection_status", "attribution", "processes", "binding_scopes", "complete"}
    assert set(result["credential_permissions"]) == {"collection_status", "files_checked", "owner_only", "other_readable", "acl_evaluated", "context_matches"}
    assert set(result["command_approval"]) == {"collection_status", "policy", "configuration_scope", "complete"}


@pytest.mark.parametrize("timestamp", [True, -1, 1.5, CANARY, 253402300800])
def test_invalid_observation_time_is_fixed_error(timestamp):
    with pytest.raises(ValueError, match="^Invalid observation time$"):
        collector.collect_endpoint_technical_evidence([], observed_at=timestamp)
