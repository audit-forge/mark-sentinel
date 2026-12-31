"""Fetch one reviewed Pillow proof wheel from the private wheelhouse and verify it.

The wheel is UNAPPROVED proof material. This script neither audits nor approves it.
It fails closed: any missing input, redirect, size excess or hash mismatch aborts.
"""

import argparse
import os
from pathlib import Path
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

try:
    from scripts import verified_pillow_wheel as verifier
except ImportError:  # executed as a plain script: scripts/ is sys.path[0]
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import verified_pillow_wheel as verifier  # noqa: E402

PREFIX = "unapproved/proof-53043967333"
MAX_BYTES = 64 * 1024 * 1024
BUCKET_PATTERN = re.compile(r"[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow redirects: the bearer token must not be forwarded."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "Redirects are not allowed", headers, fp)


def object_url(bucket, filename, prefix=PREFIX):
    if not BUCKET_PATTERN.fullmatch(bucket or ""):
        raise ValueError("Invalid or missing wheelhouse bucket name")
    name = urllib.parse.quote(f"{prefix}/{filename}", safe="")
    return f"https://storage.googleapis.com/storage/v1/b/{bucket}/o/{name}?alt=media"


def fetch(target, bucket, destination, token, opener=None):
    if target not in verifier.WHEELS:
        raise ValueError(f"Unknown target: {target}")
    if not token:
        raise ValueError("Missing wheelhouse access token")
    filename = verifier.WHEELS[target][0]
    opener = opener or urllib.request.build_opener(_NoRedirect).open
    request = urllib.request.Request(object_url(bucket, filename),
                                     headers={"Authorization": f"Bearer {token}"})
    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=False)
    path = destination / filename
    total = 0
    with opener(request, timeout=120) as response, path.open("xb") as output:
        while chunk := response.read(1024 * 1024):
            total += len(chunk)
            if total > MAX_BYTES:
                raise ValueError("Wheel exceeds size limit")
            output.write(chunk)
    verifier.handoff(destination, target)
    return path


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=verifier.WHEELS)
    parser.add_argument("destination", type=Path, help="new, empty directory for the wheel")
    args = parser.parse_args(argv)
    try:
        fetch(args.target, os.environ.get("WHEELHOUSE_BUCKET", ""), args.destination,
              os.environ.get("WHEELHOUSE_TOKEN", ""))
    except (OSError, ValueError, urllib.error.URLError) as exc:
        print(f"FAILED (unapproved): {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    print(f"Fetched and verified {args.target} wheel; unapproved, not an audit gate.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
