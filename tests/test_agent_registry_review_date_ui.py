import shutil
import subprocess
import os
import json

import pytest

from server import _build_fleet_html


def test_review_date_validation_and_retry():
    node = shutil.which('node')
    if not node:
        pytest.skip('node is required for the JavaScript UI test')
    page = _build_fleet_html([], current_user_role='admin')
    helpers = page[page.index('function validAgentReviewDate(value)'):page.index('async function loadAgentRegistry(offset)')]
    function = helpers + page[page.index('async function reviewAgentIdentity(item)'):page.index('async function loadAgentRegistryAudit(offset)')]
    script = function + r'''
const assert = require('assert');
let replies, prompts, alerts, requests, response, loads, refreshResult = true;
global.prompt = (message, value) => { prompts.push([message, value]); return replies.shift(); };
global.alert = message => alerts.push(message);
global.agentRegistryUrl = value => value;
global.agentRegistryOffset = 0;
global.loadAgentRegistry = async offset => { loads++; assert.equal(offset, 23); return refreshResult; };
global.agentRegistryOffset = 23;
global.fetch = async (url, options) => { requests.push(JSON.parse(options.body)); if (response instanceof Error) throw response; return response; };
async function run() {
  response = {ok: true, json: async () => ({ok: true, review_date_updated: true})}; loads = 0;
  replies = ['owner', 'purpose', 'approved', '2027-02-29', '0000-01-01', '2028-02-29'];
  prompts = []; alerts = []; requests = [];
  await reviewAgentIdentity({id: 1, approval_status: 'unapproved', observation_revision: 7, next_review_due_date: null});
  assert.equal(alerts.length, 2);
  assert.match(alerts[0], /valid calendar date.*YYYY-MM-DD/);
  assert.equal(prompts[4][1], '2027-02-29');
  assert.equal(prompts[5][1], '0000-01-01');
  assert.deepEqual(requests, [{owner: 'owner', purpose: 'purpose', approval_status: 'approved', observation_revision: 7, next_review_due_date: '2028-02-29'}]);
  replies = ['owner', 'purpose', 'approved', '2028-13-01', null];
  prompts = []; alerts = []; requests = [];
  await reviewAgentIdentity({id: 1, approval_status: 'unapproved', next_review_due_date: null});
  assert.equal(requests.length, 0);
  assert.equal(alerts.length, 1);
  replies = ['owner', 'purpose', 'approved', '']; requests = [];
  await reviewAgentIdentity({id: 1, approval_status: 'unapproved', next_review_due_date: '2028-02-29'});
  assert.equal(requests[0].next_review_due_date, null);
  for (const item of [
    {id: 1, approval_status: 'unapproved'},
    {id: 1, approval_status: 'unapproved', next_review_due_date: null},
    {id: 1, approval_status: 'unapproved', next_review_due_date: '2028-02-29'},
  ]) {
    replies = ['owner', 'purpose', 'approved', item.next_review_due_date || '']; requests = []; alerts = [];
    response = {ok: true, json: async () => ({ok: true})};
    await reviewAgentIdentity(item);
    assert.equal(Object.hasOwn(requests[0], 'next_review_due_date'), false);
    assert.equal(alerts.length, 0);
  }
  for (const result of [new Error('response lost'), {ok: false, status: 400}, {ok: true, json: async () => ({ok: true})},
                        {ok: true, json: async () => { throw Error('bad JSON'); }}]) {
    response = result; replies = ['owner', 'purpose', 'approved', '2030-01-02']; requests = []; alerts = [];
    const before = loads;
    await reviewAgentIdentity({id: 1, approval_status: 'unapproved', next_review_due_date: null});
    assert.equal(requests.length, 1);
    assert.equal(requests[0].next_review_due_date, '2030-01-02');
    assert.match(alerts[0], /outcome is unconfirmed; changes may have been applied/);
    if (result.status === 400) assert.match(alerts[0], /may not support date edits, or the request may be invalid/);
    assert.equal(loads, before + 1);
  }
  refreshResult = false; response = new Error('response lost');
  replies = ['owner', 'purpose', 'approved', '2030-01-02']; requests = []; alerts = [];
  await reviewAgentIdentity({id: 1, approval_status: 'unapproved', next_review_due_date: null});
  assert.equal(requests.length, 1);
  assert.match(alerts[0], /unconfirmed/);
  assert.match(alerts[1], /refresh failed or was superseded/);
}
run().catch(error => { console.error(error); process.exitCode = 1; });
'''
    subprocess.run([node, '-e', script], check=True, capture_output=True, text=True)


def test_unconfirmed_write_refreshes_scoped_rows_and_clears_them_on_failure():
    node = shutil.which('node')
    if not node:
        pytest.skip('node is required for the JavaScript UI test')
    page = _build_fleet_html([], current_user_role='admin')
    helpers = page[page.index('function validAgentReviewDate(value)'):page.index('function agentAttentionReasons(item, now)')]
    functions = page[page.index('async function loadAgentRegistry(offset)'):page.index('async function loadAgentRegistryAudit(offset)')]
    script = helpers + functions + r'''
const assert = require('assert/strict');
let agentRegistryRequest = 0, agentRegistryLoading = false, agentRegistryOffset = 5;
let agentRegistryNext = null, agentRegistryPage = {items: [{owner: 'stale'}]};
const nodes = Object.fromEntries(['agent-registry-status', 'agent-registry-rows', 'agent-review-timezone',
  'agent-registry-prev', 'agent-registry-next'].map(id => [id, {textContent: '', disabled: false, replaceChildren() { this.cleared = true; }}]));
global.document = {getElementById: id => nodes[id]};
global.agentRegistryUrl = path => new URL('https://example.test' + path + '?client_org=org-a');
let replies, alerts, calls, failRefresh, rendered;
global.prompt = () => replies.shift();
global.alert = message => alerts.push(message);
global.renderAgentRegistry = () => { rendered = agentRegistryPage.items[0]; };
global.fetch = async (url, options) => {
  calls.push([String(url), options?.method || 'GET']);
  if (options?.method === 'POST') throw Error('response lost after commit');
  if (failRefresh) throw Error('network');
  return {ok: true, json: async () => ({items: [{owner: 'committed'}], next_offset: null})};
};
async function run() {
  for (failRefresh of [false, true]) {
    replies = ['owner', 'purpose', 'approved', '2030-01-02']; alerts = []; calls = []; rendered = null;
    agentRegistryPage = {items: [{owner: 'stale'}]}; nodes['agent-registry-rows'].cleared = false;
    await reviewAgentIdentity({id: 1, observation_revision: 3, next_review_due_date: null});
    assert.equal(calls.length, 2);
    assert.deepEqual(calls.map(call => call[1]), ['POST', 'GET']);
    assert.match(calls[1][0], /client_org=org-a/);
    assert.match(calls[1][0], /offset=5/);
    assert.match(alerts[0], /unconfirmed/);
    assert.equal(nodes['agent-registry-rows'].cleared, true);
    if (failRefresh) {
      assert.equal(agentRegistryPage, null);
      assert.match(nodes['agent-registry-status'].textContent, /unavailable/);
      assert.match(alerts[1], /refresh failed/);
    } else {
      assert.equal(rendered.owner, 'committed');
      assert.equal(alerts.length, 1);
    }
  }
}
run().catch(error => { console.error(error); process.exitCode = 1; });
'''
    subprocess.run([node, '-e', script], check=True, capture_output=True, text=True)


@pytest.mark.parametrize(('zone', 'expected'), [
    ('UTC', ['Upcoming', 'Due today', 'Overdue', 'Due today', 'Due today']),
    ('America/Los_Angeles', ['Upcoming', 'Upcoming', 'Due today', 'Upcoming', 'Due today']),
    ('Pacific/Kiritimati', ['Due today', 'Due today', 'Overdue', 'Due today', 'Overdue']),
])
def test_review_date_status_local_calendar(zone, expected):
    node = shutil.which('node')
    if not node:
        pytest.skip('node is required for the JavaScript UI test')
    page = _build_fleet_html([], current_user_role='admin')
    helpers = page[page.index('function validAgentReviewDate(value)'):page.index('async function loadAgentRegistry(offset)')]
    script = helpers + '\nconst expected = ' + json.dumps(expected) + r''';
const assert = require('assert/strict');
const at = instant => new Date(instant);
for (const [i, instant] of ['2028-02-28T23:59:59Z', '2028-02-29T00:00:00Z', '2028-03-01T00:00:00Z'].entries()) {
  assert.equal(agentReviewDateText('2028-02-29', at(instant)), `2028-02-29 (${expected[i]})`);
}
assert.equal(agentReviewDateText('2028-03-12', at('2028-03-12T07:59:59Z')), `2028-03-12 (${expected[3]})`);
assert.equal(agentReviewDateText('2028-03-12', at('2028-03-12T10:00:00Z')), `2028-03-12 (${expected[4]})`);
if (process.env.TZ === 'America/Los_Angeles') {
  for (const instant of ['2028-03-12T09:59:59Z', '2028-03-12T10:00:00Z', '2028-11-05T08:59:59Z', '2028-11-05T09:00:00Z']) {
    const date = instant.includes('03-12') ? '2028-03-12' : '2028-11-05';
    assert.equal(agentReviewDateText(date, at(instant)), `${date} (Due today)`);
  }
  assert.equal(agentReviewDateText('2028-01-01', at('2028-01-01T00:00:00Z')), '2028-01-01 (Upcoming)');
  assert.equal(agentReviewDateText('2028-01-01', at('2028-01-01T08:00:00Z')), '2028-01-01 (Due today)');
}
for (const date of ['2027-02-29', '1900-02-29', '0000-01-01', '2028-13-01', '2028-04-31', '2028-2-09', '2028-01-01\n']) {
  assert.equal(validAgentReviewDate(date), false, date);
  assert.ok(agentReviewDateText(date, at('2028-01-01T00:00:00Z')).endsWith('(Unknown)'));
}
assert.equal(validAgentReviewDate('2000-02-29'), true);
assert.equal(validAgentReviewDate('0001-01-01'), true);
assert.equal(agentReviewDateText(null, at('2028-01-01T00:00:00Z')), 'Not specified (Unknown)');
assert.equal(agentReviewDateText(undefined, at('2028-01-01T00:00:00Z')), 'Not specified (Unknown)');
assert.equal(agentReviewDateText('', at('2028-01-01T00:00:00Z')), 'Not specified (Unknown)');
assert.equal(agentReviewDateText(false, at('2028-01-01T00:00:00Z')), 'false (Unknown)');
assert.equal(agentReviewDateText(0, at('2028-01-01T00:00:00Z')), '0 (Unknown)');
for (const now of [new Date(NaN), null, {}, new Date('0000-01-01T00:00:00Z'), {getFullYear: () => 2028, getMonth: () => 1, getDate: () => 30}]) {
  assert.equal(agentReviewDateText('2028-02-29', now), '2028-02-29 (Unknown)');
}
assert.equal(agentReviewTimezone(), process.env.TZ);
const realIntl = global.Intl;
global.Intl = undefined;
assert.equal(agentReviewTimezone(), 'Unknown');
global.Intl = {DateTimeFormat: () => ({resolvedOptions: () => ({timeZone: ''})})};
assert.equal(agentReviewTimezone(), 'Unknown');
global.Intl = realIntl;
'''
    subprocess.run([node, '-e', script], check=True, capture_output=True, text=True,
                   env={**os.environ, 'TZ': zone})
