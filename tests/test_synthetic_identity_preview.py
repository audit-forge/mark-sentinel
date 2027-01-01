"""Boundaries of the isolated Arckon synthetic identity preview."""

from copy import deepcopy

import pytest

from synthetic_identity_preview import preview_synthetic_identities


def test_explicit_proposals_and_absence_do_not_change_inputs():
    fixture = {'identities': [{'identity_id': 'one', 'registry_id': 1},
                              {'identity_id': 'two', 'registry_id': 99},
                              {'identity_id': 'three'}]}
    registry = [{'id': 1, 'client_org_id': 'org-a'}]
    before = deepcopy((fixture, registry))
    assert preview_synthetic_identities('org-a', fixture, registry) == {
        'source': 'arckon_synthetic_fixture', 'verification': 'unverified',
        'client_org_id': 'org-a', 'items': [
            {'identity_id': 'one', 'proposal_status': 'proposed_unverified_link', 'registry_id': 1},
            {'identity_id': 'two', 'proposal_status': 'not_found_in_supplied_projection', 'registry_id': 99},
            {'identity_id': 'three', 'proposal_status': 'no_proposal', 'registry_id': None},
        ]}
    assert (fixture, registry) == before


def test_partial_projection_does_not_claim_registry_absence():
    fixture = {'identities': [{'identity_id': 'one', 'registry_id': 2}]}
    full_projection = [{'id': 1, 'client_org_id': 'org-a'},
                       {'id': 2, 'client_org_id': 'org-a'}]
    partial = preview_synthetic_identities('org-a', fixture, full_projection[:1])
    complete = preview_synthetic_identities('org-a', fixture, full_projection)
    assert partial['items'][0]['proposal_status'] == 'not_found_in_supplied_projection'
    assert complete['items'][0]['proposal_status'] == 'proposed_unverified_link'
    assert partial['verification'] == complete['verification'] == 'unverified'


def test_schema_cannot_establish_values_are_synthetic_or_non_secret():
    # This dummy value has the shape of a secret, but is synthetic test data.
    fixture = {'identities': [{'identity_id': 'example_secret_like_value'}]}
    result = preview_synthetic_identities('org-a', fixture, [])
    assert result['items'][0]['identity_id'] == 'example_secret_like_value'
    assert result['verification'] == 'unverified'


@pytest.mark.parametrize(('scope', 'fixture', 'registry'), [
    ('', {'identities': []}, []),
    (None, {'identities': []}, []),
    ('org-a', {'identities': [], 'client_org_id': 'org-a'}, []),
    ('org-a', {'identities': [{'identity_id': 'a', 'name': 'a'}]}, []),
    ('org-a', {'identities': [{'identity_id': 'a', 'token': 'secret'}]}, []),
    ('org-a', {'identities': [{'identity_id': 'a', 'registry_id': None}]}, []),
    ('org-a', {'identities': [{'identity_id': 'a', 'registry_id': True}]}, []),
    ('org-a', {'identities': [{'identity_id': 'a'}, {'identity_id': 'a'}]}, []),
    ('org-a', {'identities': [{'identity_id': 'a', 'registry_id': 1},
                              {'identity_id': 'b', 'registry_id': 1}]}, []),
    ('org-a', {'identities': []}, [{'id': 1, 'client_org_id': 'org-b'}]),
    ('org-a', {'identities': []}, [{'id': 1, 'client_org_id': 'org-a'}] * 2),
    ('org-a', {'identities': []}, [{'id': 1, 'client_org_id': 'org-a', 'approval_status': 'approved'}]),
    ('org-a', {'identities': [{'identity_id': 'a'}] * 201}, []),
    ('org-a', {'identities': []}, [{'id': 1, 'client_org_id': 'org-a'}] * 201),
    ('org-a', {'identities': [{'identity_id': 'x' * 129}]}, []),
    ('org-a', {'identities': [{'identity_id': 'email@example.test'}]}, []),
])
def test_rejects_invalid_ambiguous_or_cross_scope_input(scope, fixture, registry):
    with pytest.raises(ValueError, match='^invalid preview input$'):
        preview_synthetic_identities(scope, fixture, registry)


def test_empty_input_is_valid():
    assert preview_synthetic_identities('org-a', {'identities': []}, [])['items'] == []
