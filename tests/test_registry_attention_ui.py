import shutil
import subprocess

import pytest

from server import _build_fleet_html


def test_attention_reasons():
    node = shutil.which('node')
    if not node:
        pytest.skip('node required')
    page = _build_fleet_html([], current_user_role='admin')
    helpers = page[page.index('function validAgentReviewDate(value)'):page.index('function renderAgentRegistry()')]
    script = helpers + r'''
const assert = require('assert/strict');
const now = new Date(2028, 1, 29, 12);
const base = {owner: 'Owner', approval_status: 'approved', record_kind: 'agent'};
const reasons = overrides => agentAttentionReasons({...base, ...overrides}, now).join(' ');
assert.equal(reasons({}), '');
assert.match(reasons({owner: ' \t '}), /Owner unassigned/);
for (const approval_status of ['unapproved', 'under_review']) assert.match(reasons({approval_status}), /review approval/);
assert.match(reasons({record_kind: 'mcp_server', observation_stale: true}), /fresh observation.*do not update/);
assert.equal(reasons({observation_stale: true}), '');
assert.match(reasons({next_review_due_date: '2028-02-29'}), /due today/);
assert.match(reasons({next_review_due_date: '2028-02-28'}), /overdue/);
for (const date of [null, 'invalid', '2028-03-01']) assert.equal(reasons({next_review_due_date: date}), '');
assert.equal(agentAttentionReasons({...base, next_review_due_date: '2028-02-29'}, new Date(NaN)).length, 0);
'''
    subprocess.run([node, '-e', script], check=True, capture_output=True, text=True)
