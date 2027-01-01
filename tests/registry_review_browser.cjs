// Minimal CDP driver for the opt-in isolated registry browser test.
const {spawn} = require('node:child_process');
const fs = require('node:fs');
const assert = require('node:assert/strict');

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
async function waitFor(fn, label) {
  for (let i = 0; i < 100; i++) {
    const result = await fn();
    if (result) return result;
    await sleep(100);
  }
  throw new Error('Timed out: ' + label);
}

async function main() {
  const chrome = spawn(process.env.CHROME_BIN, [
    '--headless=new', '--remote-debugging-address=127.0.0.1', '--remote-debugging-port=0',
    '--user-data-dir=' + process.env.TEST_PROFILE, '--no-first-run', '--no-default-browser-check',
    '--disable-background-networking', '--disable-extensions', '--disable-sync', '--no-proxy-server',
    '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost', 'about:blank',
  ], {stdio: 'ignore'});
  let ws;
  try {
    const portFile = process.env.TEST_PROFILE + '/DevToolsActivePort';
    const port = await waitFor(() => fs.existsSync(portFile) && fs.readFileSync(portFile, 'utf8').split('\n')[0], 'Chrome startup');
    const targets = await (await fetch('http://127.0.0.1:' + port + '/json')).json();
    ws = new WebSocket(targets.find(t => t.type === 'page').webSocketDebuggerUrl);
    await new Promise((resolve, reject) => { ws.onopen = resolve; ws.onerror = reject; });
    let id = 0;
    const pending = new Map();
    let dialogs = [];
    let dialogFailure;
    let dialogHandled = Promise.resolve();
    let mutations = 0;
    let loads = 0;
    ws.onmessage = event => {
      const msg = JSON.parse(event.data);
      if (msg.id) {
        const p = pending.get(msg.id); pending.delete(msg.id);
        if (p) msg.error ? p.reject(new Error(msg.error.message)) : p.resolve(msg.result);
      } else if (msg.method === 'Page.loadEventFired') {
        loads++;
      } else if (msg.method === 'Network.requestWillBeSent') {
        const request = msg.params.request;
        if (request.method !== 'GET' && new URL(request.url).pathname.startsWith('/api/fleet/agent-registry/')) mutations++;
      } else if (msg.method === 'Page.javascriptDialogOpening') {
        const expected = dialogs.shift();
        if (!expected || !msg.params.message.includes(expected.message) ||
            (expected.defaultValue !== undefined && msg.params.defaultPrompt !== expected.defaultValue)) {
          dialogFailure = new Error('Unexpected dialog: ' + msg.params.message);
          send('Page.handleJavaScriptDialog', {accept: false}).catch(() => {});
        } else {
          dialogHandled = send('Page.handleJavaScriptDialog', {accept: expected.accept !== false, promptText: expected.value || ''}).catch(e => { dialogFailure = e; });
        }
      }
    };
    function send(method, params = {}) {
      return new Promise((resolve, reject) => {
        const key = ++id; pending.set(key, {resolve, reject});
        ws.send(JSON.stringify({id: key, method, params}));
      });
    }
    async function evaluate(expression) {
      const result = await send('Runtime.evaluate', {expression, returnByValue: true});
      if (result.exceptionDetails) throw new Error(result.exceptionDetails.text);
      return result.result.value;
    }
    async function until(expression, label) {
      await waitFor(async () => { if (dialogFailure) throw dialogFailure; return evaluate(expression); }, label);
    }
    async function reload() {
      const previous = loads;
      await send('Page.reload');
      await waitFor(() => loads > previous, 'page reload');
    }
    await send('Page.enable');
    await send('Network.enable');
    await send('Emulation.setTimezoneOverride', {timezoneId: 'America/Los_Angeles'});
    await send('Page.addScriptToEvaluateOnNewDocument', {source: `
      window.testClock = '2028-02-28T23:59:59Z';
      const realSetInterval = window.setInterval;
      window.setInterval = function(fn, delay, ...args) {
        if (delay === 30000 && String(fn).includes('page-agent-registry')) window.registryInterval = fn;
        return realSetInterval.call(this, fn, delay, ...args);
      };
      const RealDate = Date;
      window.Date = class extends RealDate {
        constructor(...args) { super(...(args.length ? args : [window.testClock])); }
        static now() { return new RealDate(window.testClock).getTime(); }
      };
    `});
    await send('Network.setCookie', {name: 'sentinel_session', value: process.env.TEST_COOKIE, url: process.env.TEST_URL, httpOnly: true, sameSite: 'Strict'});
    await send('Page.navigate', {url: process.env.TEST_URL});
    await until("document.querySelector('#nav-agent-registry')", 'dashboard');
    await evaluate("document.querySelector('#nav-agent-registry').click()");
    await until("document.querySelector('#agent-registry-rows button')", 'registry row');
    const cell = "document.querySelector('#agent-registry-rows tr')?.cells[7]?.textContent";
    assert.equal(await evaluate(cell), 'Not specified (Unknown)');
    assert.match(await evaluate("document.querySelector('#page-agent-registry').textContent"), /local calendar date and clock, which may be incorrect/);
    assert.match(await evaluate("document.querySelector('#page-agent-registry').textContent"), /refresh the registry after the local date, timezone, or clock changes/);
    assert.equal(await evaluate("document.querySelector('#agent-review-timezone').textContent"), 'America/Los_Angeles');
    assert.match(await evaluate("document.querySelector('#page-agent-registry').textContent"), /scheduling is not enforced.*does not indicate a review was completed/);
    const savedCell = "'2028-02-29 (Upcoming)'";
    dialogs = [
      {message: 'Owner', value: 'Browser Owner'}, {message: 'Business purpose', value: 'Testing'},
      {message: 'Status:', value: 'approved'}, {message: 'Next review due date', value: '2027-02-29'},
      {message: 'valid calendar date'}, {message: 'Next review due date', value: '2028-02-29'},
    ];
    await evaluate("document.querySelector('#agent-registry-rows button').click(); true");
    await until(cell + ' === ' + savedCell, 'saved leap date and status rendered');
    assert.equal(dialogs.length, 0);
    assert.ok(mutations > 0, 'DevTools must observe the successful registry mutation');
    const mutationsBeforeRefresh = mutations;
    const refresh = "[...document.querySelectorAll('#page-agent-registry button')].find(b => b.textContent === 'Refresh registry').click()";
    await evaluate("window.testClock = '2028-02-29T00:00:00Z'");
    assert.equal(await evaluate(cell), '2028-02-29 (Upcoming)', 'status remains a snapshot until refresh');
    await evaluate("window.previousRegistryRow = document.querySelector('#agent-registry-rows tr')");
    await evaluate(refresh);
    await until("document.querySelector('#agent-registry-rows tr') && document.querySelector('#agent-registry-rows tr') !== window.previousRegistryRow && " + cell + " === '2028-02-29 (Upcoming)'", 'completed refresh at UTC midnight is still previous local day');
    await evaluate("window.testClock = '2028-02-29T08:00:00Z'");
    await evaluate(refresh);
    await until(cell + " === '2028-02-29 (Due today)'", 'local midnight refresh shows due today');
    await evaluate("window.testClock = '2028-03-01T08:00:00Z'");
    await evaluate(refresh);
    await until(cell + " === '2028-02-29 (Overdue)'", 'next local midnight refresh shows overdue');
    await send('Emulation.setTimezoneOverride', {timezoneId: 'Pacific/Kiritimati'});
    await evaluate("window.testClock = '2028-02-28T10:00:00Z'");
    await evaluate(refresh);
    await until(cell + " === '2028-02-29 (Due today)'", 'timezone change and refresh uses new local date');
    assert.equal(await evaluate("document.querySelector('#agent-review-timezone').textContent"), 'Pacific/Kiritimati');
    await send('Emulation.setTimezoneOverride', {timezoneId: 'America/Los_Angeles'});
    await evaluate(`window.originalFetch = window.fetch;
      window.fetch = (...args) => new Promise(resolve => { window.failRegistryFetch = () => resolve({ok: false}); });`);
    await evaluate(refresh);
    assert.equal(await evaluate("document.querySelector('#agent-review-timezone').textContent"), 'Loading...');
    assert.equal(await evaluate("document.querySelector('#agent-registry-rows tr')"), null);
    await evaluate('window.failRegistryFetch()');
    await until("document.querySelector('#agent-registry-status').textContent === 'Registry unavailable. Results are not shown.'", 'failed refresh completes');
    assert.equal(await evaluate("document.querySelector('#agent-review-timezone').textContent"), 'Unknown');
    assert.equal(await evaluate("document.querySelector('#agent-registry-rows tr')"), null);
    await evaluate('window.fetch = window.originalFetch');
    await evaluate(refresh);
    await until(cell + " === '2028-02-29 (Upcoming)'", 'successful refresh after failure');
    assert.equal(await evaluate("document.querySelector('#agent-review-timezone').textContent"), 'America/Los_Angeles');
    assert.equal(mutations, mutationsBeforeRefresh, 'refresh must not send a registry mutation');
    await reload();
    await until("document.querySelector('#nav-agent-registry')", 'reload');
    await evaluate("document.querySelector('#nav-agent-registry').click()");
    await until(cell + ' === ' + savedCell, 'date and status persisted after reload');
    const mutationsBeforeCancel = mutations;
    dialogs = [
      {message: 'Owner', value: 'Cancelled Owner'}, {message: 'Business purpose', value: 'Testing'},
      {message: 'Status:', value: 'approved'},
      {message: 'Next review due date', defaultValue: '2028-02-29', accept: false},
    ];
    await evaluate("document.querySelector('#agent-registry-rows button').click(); true");
    await waitFor(() => { if (dialogFailure) throw dialogFailure; return dialogs.length === 0; }, 'cancel review');
    await dialogHandled;
    if (dialogFailure) throw dialogFailure;
    await reload();
    await until("document.querySelector('#nav-agent-registry')", 'reload after cancellation');
    await evaluate("document.querySelector('#nav-agent-registry').click()");
    await until(cell + ' === ' + savedCell, 'cancelled date unchanged');
    assert.equal(await evaluate("document.querySelector('#agent-registry-rows tr').cells[4].textContent"), 'Browser Owner');
    assert.equal(mutations, mutationsBeforeCancel, 'cancelling must not send a registry mutation');
    dialogs = [
      {message: 'Owner', value: 'Browser Owner'}, {message: 'Business purpose', value: 'Testing'},
      {message: 'Status:', value: 'approved'}, {message: 'Next review due date', defaultValue: '2028-02-29', value: ''},
    ];
    await evaluate("document.querySelector('#agent-registry-rows button').click(); true");
    await until(cell + " === 'Not specified (Unknown)'", 'cleared date rendered');
    assert.equal(dialogs.length, 0);
    const beforeFilter = mutations;
    await evaluate(`window.pendingRegistry = []; window.registryOffsets = [];
      window.fetch = (url, options) => {
        if (String(url).includes('/api/fleet/agent-registry?')) {
          window.registryOffsets.push(new URL(url).searchParams.get('offset'));
          return new Promise(resolve => window.pendingRegistry.push(resolve));
        }
        return window.originalFetch(url, options);
      };
      window.answerRegistry = (index, items, next_offset) => window.pendingRegistry[index]({ok: true, json: async () => ({items, next_offset})});
      window.cleanItem = {id: 1, agent_name: '<img src=x onerror=alert(1)>', record_kind: 'agent', agent_type: 'test', owner: 'Owner', approval_status: 'approved'};
      window.staleItem = {...window.cleanItem, id: 2, agent_name: 'Stale MCP', record_kind: 'mcp_server', observation_stale: true, owner: '  ', approval_status: 'under_review'};`);
    await evaluate(refresh);
    await evaluate("document.querySelector('#agent-registry-attention').click()");
    assert.equal(await evaluate("document.querySelectorAll('#agent-registry-rows tr').length"), 0);
    await evaluate('window.answerRegistry(0, [window.cleanItem], 100)');
    await until("document.querySelector('#agent-registry-status').textContent.includes('Showing 0 of 1')", 'zero matches');
    assert.equal(await evaluate("document.querySelector('#agent-registry-next').disabled"), false);
    await evaluate("document.querySelector('#agent-registry-next').click()");
    await evaluate('window.answerRegistry(1, [window.staleItem], null)');
    await until("document.querySelector('#agent-registry-rows tr')?.textContent.includes('Stale MCP')", 'next filtered page');
    assert.match(await evaluate("document.querySelector('#agent-registry-rows tr').textContent"), /Owner unassigned.*under_review.*fresh observation.*do not update/);
    assert.equal(await evaluate("document.querySelector('#agent-registry-rows button')"), null);
    assert.equal(await evaluate("document.querySelector('#agent-registry-prev').disabled"), false);
    await evaluate("document.querySelector('#agent-registry-prev').click()");
    await evaluate('window.answerRegistry(2, [], 100)');
    await until("document.querySelector('#agent-registry-status').textContent.includes('Showing 0 of 0')", 'empty page');
    assert.equal(await evaluate("document.querySelector('#agent-registry-next').disabled"), false);
    await evaluate('window.oldRegistryFinished = false; loadAgentRegistry(agentRegistryOffset).then(() => window.oldRegistryFinished = true)');
    await evaluate(refresh);
    await evaluate('window.answerRegistry(4, [window.cleanItem], null)');
    await until("document.querySelector('#agent-registry-status').textContent.includes('Showing 0 of 1')", 'newer response');
    await evaluate('window.answerRegistry(3, [window.staleItem], 100)');
    await until('window.oldRegistryFinished', 'older response fully processed');
    assert.equal(await evaluate("document.querySelectorAll('#agent-registry-rows tr').length"), 0);
    await evaluate("document.querySelector('#agent-registry-attention').click()");
    assert.equal(await evaluate("document.querySelector('#agent-registry-rows tr').cells[0].textContent"), '<img src=x onerror=alert(1)>');
    assert.equal(await evaluate("document.querySelector('#agent-registry-rows img')"), null);
    await evaluate(refresh);
    await evaluate("document.querySelector('#agent-registry-attention').click()");
    await evaluate('window.pendingRegistry[5]({ok: false})');
    await until("document.querySelector('#agent-registry-status').textContent.includes('Registry unavailable')", 'failed filtered refresh');
    await evaluate("document.querySelector('#agent-registry-attention').click()");
    assert.equal(await evaluate("document.querySelectorAll('#agent-registry-rows tr').length"), 0);
    assert.equal(await evaluate("document.querySelector('#agent-registry-next').disabled"), true);
    assert.equal(await evaluate('typeof window.registryInterval'), 'function');
    assert.equal(await evaluate('document.hidden'), false);
    await evaluate(refresh);
    await evaluate('window.answerRegistry(6, [window.cleanItem], 100)');
    await until("!document.querySelector('#agent-registry-next').disabled", 'page ready for navigation race');
    await evaluate("document.querySelector('#agent-registry-attention').click()");
    await evaluate("document.querySelector('#agent-registry-next').click()");
    assert.equal(await evaluate('window.registryOffsets[7]'), '100');
    await evaluate('window.registryInterval()');
    assert.equal(await evaluate('window.pendingRegistry.length'), 8, 'interval must not supersede navigation');
    await evaluate('window.answerRegistry(7, [window.staleItem], null)');
    await until("document.querySelector('#agent-registry-rows tr')?.textContent.includes('Stale MCP')", 'navigation survives interval');
    await evaluate("document.querySelector('#agent-registry-prev').click()");
    assert.equal(await evaluate('window.registryOffsets[8]'), '0');
    await evaluate('window.registryInterval()');
    assert.equal(await evaluate('window.pendingRegistry.length'), 9, 'interval must not supersede previous navigation');
    await evaluate('window.pendingRegistry[8]({ok: false})');
    await until("document.querySelector('#agent-registry-status').textContent.includes('Registry unavailable')", 'navigation failure');
    assert.equal(await evaluate("document.querySelector('#agent-registry-prev').disabled && document.querySelector('#agent-registry-next').disabled"), true);
    await evaluate('window.registryInterval()');
    assert.equal(await evaluate('window.registryOffsets[9]'), '0', 'interval retries failed requested page');
    await evaluate('window.answerRegistry(9, [window.cleanItem], 100)');
    await until("document.querySelector('#agent-registry-status').textContent.includes('Showing 0 of 1')", 'failed navigation retry');
    assert.equal(await evaluate("document.querySelector('#agent-registry-next').disabled"), false);
    assert.equal(mutations, beforeFilter, 'filtering and paging must not mutate registry');
    console.log('Chrome: local timezone status refresh, invalid date retry, leap date save/reload, prefill, cancel, and clear passed');
  } finally {
    if (ws) ws.close();
    chrome.kill('SIGTERM');
    await Promise.race([new Promise(resolve => chrome.once('exit', resolve)), sleep(3000)]);
    if (chrome.exitCode === null) chrome.kill('SIGKILL');
  }
}
main().catch(error => { console.error(error); process.exitCode = 1; });
