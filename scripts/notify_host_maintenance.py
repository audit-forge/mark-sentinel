#!/usr/bin/env python3
"""Notify the existing internal recipient; never load host mail credentials."""

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import tempfile

APPLIED = Path('/opt/arckon-deploy/applied.json')
STATE = Path('/opt/arckon-maintenance')
ROOT_UID = 0
UNITS = ('arckon-capacity-report.service', 'arckon-capacity-cleanup.service',
         'arckon-recovery-backup.service')
FIELDS = ('smtp_host', 'alert_to', 'alert_from', 'smtp_port', 'credentials', 'configured', 'success')
INSPECT = ('{"id":{{json .Id}},"name":{{json .Name}},'
           '"running":{{json .State.Running}},"image":{{json .Image}},'
           '"mounts":{{json .Mounts}}}')

# Only this code executes in the container. All mailer output stays there.
CHILD = r'''
import contextlib
import json
import logging
import os
import sys
result = dict.fromkeys(FIELDS, False)
with open(os.devnull, 'w') as sink:
    with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
        logging.disable(logging.CRITICAL)
        try:
            sys.path.insert(0, '/app')
            import mailer
            result.update(
                smtp_host=bool(mailer.SMTP_HOST),
                alert_to=bool(mailer.ALERT_TO),
                alert_from=bool(mailer.ALERT_FROM),
                smtp_port=type(mailer.SMTP_PORT) is int and 1 <= mailer.SMTP_PORT <= 65535,
                credentials=bool(mailer.SMTP_USER) == bool(mailer.SMTP_PASS),
            )
            result['configured'] = all(result[k] for k in
                ('smtp_host', 'alert_to', 'alert_from', 'smtp_port', 'credentials'))
            if result['configured']:
                result['success'] = (True if payload['mode'] == 'check' else
                    mailer.send_alert(payload['subject'], payload['body']) is True)
        except BaseException:
            result['success'] = False
sys.stdout.write(json.dumps(result, sort_keys=True, separators=(',', ':')) + '\n')
'''


def require(condition):
    if not condition:
        raise ValueError('maintenance notification rejected')


@contextmanager
def trusted_directory(path):
    """Walk from / using descriptors, rejecting symlinks and writable ancestors."""
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in path.parts[1:]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
            info = os.fstat(fd)
            require(info.st_uid == ROOT_UID and not info.st_mode & 0o022)
        yield fd
    finally:
        os.close(fd)


def applied_image():
    with trusted_directory(APPLIED.parent) as parent:
        fd = os.open(APPLIED.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(stream.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_uid == ROOT_UID
                    and not info.st_mode & 0o022 and info.st_nlink == 1
                    and info.st_size <= 16384)
            raw = stream.read(16385)
            require(len(raw) <= 16384)
    image = json.loads(raw)['images']['admin']['id']
    require(isinstance(image, str) and re.fullmatch(r'sha256:[0-9a-f]{64}', image))
    return image


def docker(config, *args, input=None):
    return subprocess.run(
        ['/usr/bin/docker', '--host=unix:///var/run/docker.sock', '--config', config, *args],
        input=input, text=True, capture_output=True, timeout=25, check=False,
        env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'HOME': config, 'LANG': 'C.UTF-8'},
    )


def container_id(config, image):
    child = docker(config, 'inspect', '--type=container', '--format', INSPECT, 'sentinel-admin')
    require(child.returncode == 0 and not child.stderr)
    value = json.loads(child.stdout)
    require(set(value) == {'id', 'name', 'running', 'image', 'mounts'})
    require(value['name'] == '/sentinel-admin' and value['running'] is True
            and value['image'] == image and isinstance(value['id'], str)
            and re.fullmatch(r'[0-9a-f]{64}', value['id']))
    require(isinstance(value['mounts'], list))
    # Only deployed data/secret mounts are accepted, never interpreter or code overrides.
    for mount in value['mounts']:
        destination = mount['Destination']
        require(isinstance(destination, str))
        path = PurePosixPath(destination)
        require(str(path) == destination and '..' not in path.parts
                and any(path == base or base in path.parents for base in
                        (PurePosixPath('/data'), PurePosixPath('/licenses'),
                         PurePosixPath('/run/secrets'))))
    return value['id']


def notify(mode, unit):
    require(mode in ('check', 'test', 'failure') and unit in UNITS)
    require(os.geteuid() == ROOT_UID)
    image = applied_image()
    with trusted_directory(STATE) as fd:
        require(stat.S_IMODE(os.fstat(fd).st_mode) == 0o700)
        with tempfile.TemporaryDirectory(prefix='notify-', dir=STATE) as config:
            identity = container_id(config, image)
            payload = {'mode': mode}
            if mode != 'check':
                now = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
                capacity = os.statvfs('/')
                title = ('TEST notification only; no failure or application incident is asserted.'
                         if mode == 'test' else 'Host maintenance unit failed.')
                payload.update(
                    subject=('[Arckon host maintenance] TEST' if mode == 'test'
                             else '[Arckon host maintenance] Unit failure'),
                    body=(f'{title}\nHost: mark-sentinel\nUnit: {unit}\nUTC: {now}\n'
                          f'Root available bytes: {capacity.f_bavail * capacity.f_frsize}\n'
                          f'Root total bytes: {capacity.f_blocks * capacity.f_frsize}\n'
                          'Review the maintenance service locally. No logs or configuration are attached.\n'),
                )
            code = ('FIELDS = ' + repr(FIELDS) + '\npayload = json.loads(' + repr(json.dumps(payload)) + ')\n')
            # JSON input travels only on private stdin, never command arguments or environment.
            code = 'import json\n' + code + CHILD
            child = docker(config, 'exec', '-i', '--user', '1000:1000', identity,
                           'python', '-I', '-B', '-', input=code)
            require(child.returncode == 0 and not child.stderr)
            value = json.loads(child.stdout)
            require(isinstance(value, dict) and set(value) == set(FIELDS)
                    and all(type(v) is bool for v in value.values()))
            require(child.stdout == json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n')
            require(value['configured'] == all(value[k] for k in FIELDS[:5]))
            require(not value['success'] or value['configured'])
            print(json.dumps(value, sort_keys=True, separators=(',', ':')))
            return 0 if value['configured'] and value['success'] else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--unit', required=True, choices=UNITS)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--check', action='store_true', help='Validate configuration without sending mail')
    modes.add_argument('--test', action='store_true', help='Send one clearly labeled operational TEST')
    args = parser.parse_args(argv)
    try:
        return notify('check' if args.check else 'test' if args.test else 'failure', args.unit)
    except Exception:
        print('Maintenance notification failed (details suppressed).', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
