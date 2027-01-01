"""Isolated Arckon-defined synthetic fixture preview, not an Okta API contract.

The trusted caller supplies an authorized client_org_id and a registry projection
containing only id and client_org_id. Fixture identities contain identity_id and
an optional registry_id. The caller must supply only synthetic, non-secret values;
schema validation cannot detect secrets or establish that values are synthetic.
Do not supply provider data or credentials. One-to-one references are a restriction
of this fixture format, not a claim about real-world identity relationships.
"""

import re


_IDENTIFIER = re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,127}\Z', re.ASCII)
_MAX_ITEMS = 200
_MAX_ID = 2**63 - 1


def _identifier(value):
    return type(value) is str and _IDENTIFIER.fullmatch(value) is not None


def _registry_id(value):
    return type(value) is int and 0 < value <= _MAX_ID


def preview_synthetic_identities(client_org_id, fixture, registry_records):
    """Return unverified proposals without accessing or changing the registry.

    Authorization of client_org_id and provenance of registry_records are the
    caller's responsibility. The supplied projection may be incomplete; absence
    from it does not establish absence from the registry or any other scope.
    Invalid input raises ValueError without including input data in the error.
    """
    if not _identifier(client_org_id):
        raise ValueError('invalid preview input')
    if (type(fixture) is not dict or set(fixture) != {'identities'}
            or type(fixture['identities']) is not list
            or len(fixture['identities']) > _MAX_ITEMS
            or type(registry_records) is not list or len(registry_records) > _MAX_ITEMS):
        raise ValueError('invalid preview input')

    registry_ids = set()
    for record in registry_records:
        if (type(record) is not dict or set(record) != {'id', 'client_org_id'}
                or not _registry_id(record['id'])
                or not _identifier(record['client_org_id'])
                or record['client_org_id'] != client_org_id
                or record['id'] in registry_ids):
            raise ValueError('invalid preview input')
        registry_ids.add(record['id'])

    identities = set()
    references = set()
    items = []
    for identity in fixture['identities']:
        if (type(identity) is not dict or set(identity) not in (
                {'identity_id'}, {'identity_id', 'registry_id'})
                or not _identifier(identity['identity_id'])
                or identity['identity_id'] in identities):
            raise ValueError('invalid preview input')
        identities.add(identity['identity_id'])
        reference = identity.get('registry_id')
        if 'registry_id' in identity:
            if not _registry_id(reference) or reference in references:
                raise ValueError('invalid preview input')
            references.add(reference)
        if reference is None:
            status = 'no_proposal'
        elif reference in registry_ids:
            status = 'proposed_unverified_link'
        else:
            status = 'not_found_in_supplied_projection'
        items.append({'identity_id': identity['identity_id'],
                      'proposal_status': status, 'registry_id': reference})

    return {'source': 'arckon_synthetic_fixture', 'verification': 'unverified',
            'client_org_id': client_org_id, 'items': items}
