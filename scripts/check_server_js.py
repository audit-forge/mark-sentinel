#!/usr/bin/env python3
"""
Extract the inline JavaScript from server.py and syntax-check it with node.

Catches three classes of bug that broke the Arckon dashboard in June 2026:
  1. Unicode smart/curly quotes ('') instead of ASCII ' in JS strings
   2. Literal \\n in Python f-strings rendering as real newlines inside JS strings
   3. Source-valid f-string escapes becoming invalid JavaScript when rendered

Usage:
  python3 scripts/check_server_js.py            # check server.py in cwd
  python3 scripts/check_server_js.py server.py  # explicit path
"""
import subprocess
import sys
import tempfile
from html.parser import HTMLParser
from pathlib import Path


def _check_js(js: str, label: str) -> bool:
    """Syntax-check a JavaScript string without retaining it on disk."""
    with tempfile.NamedTemporaryFile(
        suffix=".js", mode="w", encoding="utf-8", delete=False
    ) as tmp:
        tmp.write("(function() {\n")
        tmp.write(js)
        tmp.write("\n});\n")
        tmp_path = tmp.name

    result = subprocess.run(
        ["node", "--check", tmp_path],
        capture_output=True,
        text=True,
    )
    Path(tmp_path).unlink(missing_ok=True)
    if result.returncode != 0:
        print(f"FAIL: JavaScript syntax error in {label}:\n{result.stderr.strip()}")
        return False
    return True


class _ScriptExtractor(HTMLParser):
    """Collect the text content of every <script> block in document order."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.blocks: list[str] = []
        self._current: list[str] | None = None

    def handle_starttag(self, tag, attrs):
        if tag == "script":
            self._current = []

    def handle_endtag(self, tag):
        if tag == "script" and self._current is not None:
            self.blocks.append("".join(self._current))
            self._current = None

    def handle_data(self, data):
        if self._current is not None:
            self._current.append(data)


def _extract_script_blocks(html: str) -> list[str]:
    parser = _ScriptExtractor()
    parser.feed(html)
    parser.close()
    return parser.blocks


def _largest_script(html: str) -> str:
    blocks = _extract_script_blocks(html)
    return max(blocks, key=len) if blocks else ""


def check_server_js(server_path: Path) -> bool:
    src = server_path.read_text(encoding="utf-8")
    lines = src.splitlines(keepends=True)

    # Find the main <script> block (the biggest one — the dashboard JS)
    script_starts = []
    script_ends = []
    for i, line in enumerate(lines):
        s = line.strip()
        if s == "<script>":
            script_starts.append(i)
        elif s == "</script>":
            script_ends.append(i)

    if not script_starts or not script_ends:
        print("check_server_js: no <script> blocks found — skipping")
        return True

    # Pair them up and find the largest block
    blocks = []
    for start, end in zip(script_starts, script_ends):
        if end > start:
            blocks.append((start, end, end - start))

    start, end, _ = max(blocks, key=lambda x: x[2])
    # Drop the <script>/</script> wrapper lines themselves; keep only the JS
    # body so no tag parsing is needed on the f-string source.
    js_raw = "".join(lines[start + 1:end])

    # Unescape Python f-string double-braces → single braces
    js = js_raw.replace("{{", "{").replace("}}", "}")

    # Also check for smart/curly quotes directly in the source bytes
    src_bytes = server_path.read_bytes()
    bad_chars = {
        "‘": "left single quote ‘",
        "’": "right single quote ’",
        "“": "left double quote “",
        "”": "right double quote ”",
    }
    found_bad = []
    for ch, name in bad_chars.items():
        encoded = ch.encode("utf-8")
        if encoded in src_bytes:
            # Find which lines
            for i, line in enumerate(lines, 1):
                if ch in line:
                    found_bad.append(f"  line {i}: {name} — {line.rstrip()[:80]}")

    if found_bad:
        print("FAIL: smart/curly quotes found in server.py (JS will break):")
        for msg in found_bad:
            print(msg)
        return False

    if not _check_js(js, "server.py source"):
        return False

    # The dashboard is an f-string. Check its evaluated output too: Python can
    # turn a source-valid `\n` escape into a newline inside a JS string literal.
    sys.path.insert(0, str(server_path.parent))
    try:
        import server
        rendered_js = _largest_script(server._build_fleet_html([], store=None))
    except Exception as exc:
        print(f"FAIL: could not render dashboard JavaScript: {type(exc).__name__}")
        return False
    if not rendered_js:
        print("FAIL: rendered dashboard contains no script block")
        return False
    if not _check_js(rendered_js, "rendered dashboard"):
        return False

    print(f"OK: server.py and rendered dashboard JS pass syntax checks ({len(rendered_js)} chars)")
    return True


if __name__ == "__main__":
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("server.py")
    if not path.exists():
        print(f"check_server_js: {path} not found")
        sys.exit(1)
    ok = check_server_js(path)
    sys.exit(0 if ok else 1)
