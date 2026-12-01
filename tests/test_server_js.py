"""Regression coverage for JavaScript rendered from the dashboard f-string."""

from pathlib import Path

from scripts.check_server_js import _largest_script, check_server_js


def test_rendered_dashboard_javascript_is_valid():
    root = Path(__file__).resolve().parents[1]
    assert check_server_js(root / "server.py")


def test_largest_script_extracts_content_via_html_parser():
    html = (
        "<html><body>"
        "<script>var small = 1;</script>"
        "<script type=\"text/javascript\">var big = " + "x" * 200 + ";</script>"
        "</body></html>"
    )
    # Must extract the largest block, including <script> tags carrying
    # attributes (the old regex only matched bare <script>).
    result = _largest_script(html)
    assert "var big" in result
    assert "var small" not in result


def test_largest_script_ignores_empty_external_script_tags():
    # An external <script src=...></script> has no text content; the old regex
    # returned an empty string for it, which max() would still pick when no
    # inline block existed. HTMLParser simply yields an empty data block, and
    # we return "" when there is no non-empty content.
    html = '<script src="vendor.js"></script><script>var real = "r";</script>'
    result = _largest_script(html)
    assert 'real' in result
    assert _largest_script('<p>no scripts</p>') == ""
