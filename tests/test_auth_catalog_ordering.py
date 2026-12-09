import json
import subprocess

import pytest

from scripts import promote_deployment as promotion
from tests.test_deployment_promotion import (host, live_links, manifest, mutations,
                                            release, resign)


def test_authenticated_catalog_activates_only_after_engine_success(release, host, monkeypatch):
    args, _ = host
    value = manifest(release)
    previous = live_links()
    events = []
    original_run = promotion.subprocess.run
    original_replace = promotion.replace_links
    original_save = promotion.save
    original_check = promotion.check_archive
    original_stage = promotion.stage_catalog
    original_verify = promotion.verify

    def verify(raw, signature):
        result = original_verify(raw, signature)
        events.append('authenticated-manifest')
        return result

    def check(path, descriptor):
        original_check(path, descriptor)
        events.append('authenticated-' + path.name)

    def stage(directory, metadata):
        result = original_stage(directory, metadata)
        events.append('staged')
        assert live_links() == previous
        return result

    def save(path, metadata):
        original_save(path, metadata)
        events.append(path.name)

    def run(argv, **kwargs):
        if argv[:2] == ['docker', 'load']:
            assert set(events) >= {'authenticated-manifest', 'authenticated-catalog.tar.gz',
                                   'authenticated-tenant.docker.tar.gz', 'authenticated-admin.docker.tar.gz'}
            events.append('load')
        if 'deploy_images.py' in ' '.join(argv):
            assert live_links() == previous
            assert json.loads((args.state_dir / 'pending.json').read_bytes()) == value
            transaction = json.loads((args.state_dir / 'catalog-transaction.json').read_bytes())
            assert transaction == {'manifest': value, 'previous': previous}
            promotion.verify_catalog(promotion.CATALOG_ROOT / ('v' + value['version']), value['version'])
            events.append('engine')
            result = original_run(argv, **kwargs)
            assert live_links() == previous
            assert promotion.succeeded(args.state_dir / 'successful.json', value)
            events.append('engine-success')
            return result
        return original_run(argv, **kwargs)

    def replace(links):
        assert promotion.succeeded(args.state_dir / 'successful.json', value)
        events.append('activate')
        original_replace(links)

    monkeypatch.setattr(promotion, 'verify', verify)
    monkeypatch.setattr(promotion, 'check_archive', check)
    monkeypatch.setattr(promotion, 'stage_catalog', stage)
    monkeypatch.setattr(promotion, 'save', save)
    monkeypatch.setattr(promotion.subprocess, 'run', run)
    monkeypatch.setattr(promotion, 'replace_links', replace)
    promotion.poll(args)
    assert events.index('staged') < events.index('catalog-transaction.json') < events.index('engine')
    assert events.index('engine-success') < events.index('activate') < events.index('applied.json')
    promotion.served_catalog(value)
    assert not (args.state_dir / 'catalog-transaction.json').exists()


@pytest.mark.parametrize('failure', ['activation', 'served', 'integrity', 'engine-exit'])
def test_post_success_failure_recovers_without_backend_downgrade(release, host, monkeypatch, failure):
    args, calls = host
    value = manifest(release)
    previous = live_links()
    original_run = promotion.subprocess.run
    original_replace = promotion.replace_links
    original_served = promotion.served_catalog
    signature = promotion.CATALOG_ROOT / ('v' + value['version']) / 'linux/manifest.sig'
    signature_bytes = None

    def run(argv, **kwargs):
        nonlocal signature_bytes
        result = original_run(argv, **kwargs)
        if 'deploy_images.py' in ' '.join(argv):
            if failure == 'engine-exit':
                raise subprocess.CalledProcessError(1, argv)
            if failure == 'integrity':
                signature_bytes = signature.read_bytes()
                signature.write_bytes(b'x' * 64)
        return result

    def replace(links):
        assert links != previous, 'must not restore the old catalog after backend success'
        original_replace({'linux': links['linux']})
        raise OSError('activation interrupted')

    def served(metadata):
        original_served(metadata)
        raise OSError('served check interrupted')

    monkeypatch.setattr(promotion.subprocess, 'run', run)
    if failure == 'activation':
        monkeypatch.setattr(promotion, 'replace_links', replace)
    if failure == 'served':
        monkeypatch.setattr(promotion, 'served_catalog', served)
    with pytest.raises(Exception):
        promotion.poll(args)
    assert promotion.succeeded(args.state_dir / 'successful.json', value)
    marker = (args.state_dir / 'catalog-transaction.json').read_bytes()
    pending = (args.state_dir / 'pending.json').read_bytes()
    assert not (args.state_dir / 'failed-revisions' / (value['revision'] + '.json')).exists()
    assert not (args.state_dir / 'applied.json').exists()
    if failure in ('integrity', 'engine-exit'):
        assert live_links() == previous

    # Failed recovery must also preserve intent and the high-water mark.
    calls.clear()
    if failure != 'engine-exit':
        with pytest.raises(Exception):
            promotion.poll(args)
        assert not calls
        assert (args.state_dir / 'catalog-transaction.json').read_bytes() == marker
        assert (args.state_dir / 'pending.json').read_bytes() == pending

    monkeypatch.setattr(promotion.subprocess, 'run', original_run)
    monkeypatch.setattr(promotion, 'replace_links', original_replace)
    monkeypatch.setattr(promotion, 'served_catalog', original_served)
    if signature_bytes is not None:
        signature.write_bytes(signature_bytes)
    calls.clear()
    promotion.poll(args)
    assert not mutations(calls)
    promotion.served_catalog(value)
    assert json.loads((args.state_dir / 'applied.json').read_bytes()) == value
    assert (args.state_dir / 'pending.json').read_bytes() == pending
    assert not (args.state_dir / 'catalog-transaction.json').exists()

    # A signed rollback is still rejected after recovery, before Docker mutation.
    value['revision'], value['version'] = 'b' * 40, '1.2.2'
    resign(release, value)
    (release[1].directory / 'deployment.json').write_bytes(promotion.canonical({'revision': value['revision']}))
    calls.clear()
    with pytest.raises(ValueError):
        promotion.poll(args)
    assert not mutations(calls)
