"""Offline tests for the private wheelhouse fetch; no network access."""

import hashlib
import io
import urllib.error
import urllib.request

import pytest

from scripts import fetch_verified_pillow_wheel as fetcher
from scripts import verified_pillow_wheel as verifier

BUCKET = "arckon-test-wheelhouse"


@pytest.fixture
def content(monkeypatch):
    data = b"offline wheel fixture"
    filename = verifier.WHEELS["linux"][0]
    monkeypatch.setitem(verifier.WHEELS, "linux", (filename, hashlib.sha256(data).hexdigest()))
    return data


class _Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def test_url_is_exact_and_escaped():
    url = fetcher.object_url(BUCKET, "pillow-x.whl")
    assert url == (f"https://storage.googleapis.com/storage/v1/b/{BUCKET}/o/"
                   "unapproved%2Fproof-53043967333%2Fpillow-x.whl?alt=media")


@pytest.mark.parametrize("bucket", ["", None, "A", "bad/bucket", "bucket?x=1", "-bad", "bad-"])
def test_invalid_bucket_rejected(bucket):
    with pytest.raises(ValueError):
        fetcher.object_url(bucket, "pillow-x.whl")


def test_fetch_sends_bearer_token_and_verifies(tmp_path, content):
    seen = []

    def opener(request, timeout):
        seen.append((request.full_url, request.get_header("Authorization"), timeout))
        return _Response(content)

    path = fetcher.fetch("linux", BUCKET, tmp_path / "wheelhouse", "token-value", opener)
    assert path.read_bytes() == content
    assert seen == [(fetcher.object_url(BUCKET, verifier.WHEELS["linux"][0]), "Bearer token-value", 120)]


def test_hash_mismatch_fails_closed(tmp_path, content):
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        fetcher.fetch("linux", BUCKET, tmp_path / "w", "t", lambda request, timeout: _Response(b"tampered"))


def test_missing_token_and_unknown_target(tmp_path, content):
    with pytest.raises(ValueError, match="token"):
        fetcher.fetch("linux", BUCKET, tmp_path / "w", "", None)
    with pytest.raises(ValueError, match="Unknown"):
        fetcher.fetch("plan9", BUCKET, tmp_path / "w", "t", None)


def test_existing_destination_rejected(tmp_path, content):
    (tmp_path / "w").mkdir()
    with pytest.raises(FileExistsError):
        fetcher.fetch("linux", BUCKET, tmp_path / "w", "t", lambda request, timeout: _Response(content))


def test_size_limit(tmp_path, content, monkeypatch):
    monkeypatch.setattr(fetcher, "MAX_BYTES", 4)
    with pytest.raises(ValueError, match="size limit"):
        fetcher.fetch("linux", BUCKET, tmp_path / "w", "t", lambda request, timeout: _Response(content))


def test_redirects_are_refused():
    handler = fetcher._NoRedirect()
    request = urllib.request.Request("https://storage.googleapis.com/x")
    with pytest.raises(urllib.error.HTTPError):
        handler.redirect_request(request, None, 302, "Found", {}, "https://evil.example/")


def test_main_reports_failure_without_leaking_token(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("WHEELHOUSE_BUCKET", "bad/bucket")
    monkeypatch.setenv("WHEELHOUSE_TOKEN", "super-secret-token")
    assert fetcher.main(["linux", str(tmp_path / "w")]) == 1
    captured = capsys.readouterr()
    assert "super-secret-token" not in captured.out + captured.err
    assert "FAILED" in captured.err
