#!/usr/bin/env node
// Proof of "consigne fill": fills the password field of a LOCAL TEST PAGE (http://127.0.0.1) in a real
// headless Chrome, via CDP, without the caller (the "agent") seeing the value. No request to an external host.
// The script plays two roles: the agent (it only reads the output of `consigne fill`) and the observer (the test
// page's server receives the submitted form, which proves the real value was in the field).
// usage: node e2e-fill.mjs BINARY [path to Chrome]     (TMPDIR: working directory)
import http from 'node:http'; import fs from 'node:fs'; import os from 'node:os'; import path from 'node:path'; import crypto from 'node:crypto';
import { execFileSync, spawn } from 'node:child_process';
const BIN = process.argv[2];
const CHROME = process.argv[3] || ['/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', '/usr/bin/google-chrome', '/usr/bin/chromium'].find((p) => fs.existsSync(p));
if (!BIN || !CHROME) { console.error('usage : node e2e-fill.mjs BINAIRE [Chrome]'); process.exit(2); }
const ROOT = fs.mkdtempSync(path.join(process.env.TMPDIR || os.tmpdir(), 'e2e-fill-')); const STATE = path.join(ROOT, 'state');
const CANARY = 'TEST_CANARY_SECRET_' + crypto.randomBytes(10).toString('hex');
const results = []; const ok = (n, c, d = '') => { results.push([n, !!c]); console.log(`${c ? 'PASS' : 'FAIL'} ${n}${d ? ' — ' + String(d).slice(0, 160) : ''}`); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const cons = (args, input) => { try { return { code: 0, out: execFileSync(BIN, [...args, '--state', STATE], { input, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'] }) }; } catch (e) { return { code: e.status, out: String(e.stdout || '') + String(e.stderr || '') }; } };

let received = null;
const page = http.createServer((req, res) => {
  if (req.method === 'POST') { let b = ''; req.on('data', (d) => (b += d)); req.on('end', () => { received = b; res.end('ok'); }); return; }
  res.setHeader('content-type', 'text/html');
  res.end('<!doctype html><title>login</title><form method="post" action="/submit"><input id="user" name="user" type="text"><input id="pw" name="pw" type="password"></form>');
});
await new Promise((r) => page.listen(0, '127.0.0.1', r)); const PORT = page.address().port; const PAGE = `http://127.0.0.1:${PORT}/login`;
const CDP = 19000 + Math.floor(Math.random() * 900);
const chrome = spawn(CHROME, ['--headless=new', `--remote-debugging-port=${CDP}`, '--remote-debugging-address=127.0.0.1', `--user-data-dir=${path.join(ROOT, 'profile')}`, '--no-first-run', '--no-default-browser-check', PAGE], { stdio: 'ignore' });
let srv;
const done = (code) => { try { srv?.kill(); chrome.kill(); page.close(); } catch {} try { fs.rmSync(ROOT, { recursive: true, force: true, maxRetries: 5 }); } catch {} process.exit(code); };
try {
  fs.writeFileSync(path.join(ROOT, 'pf'), 'passphrase de test 123\n');
  cons(['init', '--passphrase-file', path.join(ROOT, 'pf')]);
  srv = spawn(BIN, ['serve', '--state', STATE, '--passphrase-file', path.join(ROOT, 'pf'), '--listen', '127.0.0.1:0'], { stdio: 'ignore' });
  for (let i = 0; i < 50 && !fs.existsSync(path.join(STATE, 'admin.sock')); i++) await sleep(100);
  const add = (name, ...flags) => cons(['add', name, '--origin', 'https://login.invalid', ...flags], CANARY + '\n');
  ok('add with --fill-allow-host', add('test/page/pwd', '--fill-allow-host', `127.0.0.1:${PORT}`).code === 0);
  ok('add for another host', add('test/other/pwd', '--fill-allow-host', 'accounts.example.invalid').code === 0);
  ok('add without fill', add('test/nofill/pwd').code === 0);
  for (let i = 0; i < 50; i++) { try { if ((await (await fetch(`http://127.0.0.1:${CDP}/json/version`)).json()).Browser) break; } catch {} await sleep(200); }
  const targets = await (await fetch(`http://127.0.0.1:${CDP}/json/list`)).json(); const tgt = targets.find((t) => t.type === 'page' && t.url.startsWith(PAGE));
  ok('Headless Chrome on the local test page', !!tgt, tgt?.url);
  { // wait until the page is really loaded (otherwise the in-page guard sees about:blank and refuses, rightly)
    const w = new WebSocket(tgt.webSocketDebuggerUrl); await new Promise((res) => (w.onopen = res)); let id = 0;
    for (let i = 0; i < 50; i++) {
      const v = await new Promise((res) => { const n = ++id; w.onmessage = (m) => { const d = JSON.parse(m.data); if (d.id === n) res(d.result?.result?.value); }; w.send(JSON.stringify({ id: n, method: 'Runtime.evaluate', params: { expression: 'document.readyState + " " + location.href', returnByValue: true } })); });
      if (v === 'complete ' + PAGE) break; await sleep(200);
    }
    w.close();
  }
  const fill = (secret, sel) => cons(['fill', '--secret', secret, '--cdp', `http://127.0.0.1:${CDP}`, '--selector', sel, '--page-url-prefix', `http://127.0.0.1:${PORT}/`]);
  let r = fill('test/other/pwd', 'input[type=password]'); ok('refusal: page host not in the list', r.code !== 0 && /not allowed/.test(r.out), r.out.trim()); ok('… no leak', !r.out.includes(CANARY));
  r = fill('test/nofill/pwd', 'input[type=password]'); ok('refusal: secret without --fill-allow-host', r.code !== 0, r.out.trim());
  r = fill('test/page/pwd', '#user'); ok('refusal: text-type field', r.code !== 0 && /field refused/.test(r.out), r.out.trim()); ok('… no leak', !r.out.includes(CANARY));
  r = fill('test/page/pwd', 'input[type=password]'); ok('fill: password field filled', r.code === 0 && /filled|field_type/.test(r.out), r.out.trim()); ok('the agent\'s output does not contain the value', !r.out.includes(CANARY) && !r.out.includes(Buffer.from(CANARY).toString('base64')));
  { // fake CDP endpoint launched by a script (not a browser): the value must never reach it
    let upgraded = false, hits = 0;
    const fake = http.createServer((q, r) => { hits++; r.setHeader('content-type', 'application/json'); r.end(JSON.stringify([{ type: 'page', url: PAGE, webSocketDebuggerUrl: `ws://127.0.0.1:${fake.address().port}/x` }])); });
    fake.on('upgrade', (q, sock) => { upgraded = true; sock.destroy(); });
    await new Promise((res) => fake.listen(0, '127.0.0.1', res));
    const r2 = cons(['fill', '--secret', 'test/page/pwd', '--cdp', `http://127.0.0.1:${fake.address().port}`, '--selector', 'input[type=password]']);
    ok('refusal: fake CDP endpoint (listening process not recognized as a browser)', r2.code !== 0 && /not authenticated|browser/.test(r2.out) && !upgraded, r2.out.trim());
    ok('… the fake endpoint did not even receive a request', hits === 0);
    fake.close();
  }
  // observer: submit the form (an action of the test operator, not of the agent) and read what the page received
  const ws = new WebSocket(tgt.webSocketDebuggerUrl); await new Promise((res) => (ws.onopen = res));
  ws.send(JSON.stringify({ id: 1, method: 'Runtime.evaluate', params: { expression: 'document.forms[0].submit()' } })); await sleep(1500); ws.close();
  ok('observer: the page received the real value in pw', received && new URLSearchParams(received).get('pw') === CANARY, received ? 'received ' + received.length + ' bytes' : 'nothing received');
  const log = fs.readFileSync(path.join(STATE, 'audit.log'), 'utf8');
  ok('log: fill and fill-denied, without value', /"result":"fill"/.test(log) && /"result":"fill-denied"/.test(log) && !log.includes(CANARY));
  ok('chained log intact', cons(['verify-log']).code === 0);
} catch (e) { ok('execution', false, e.stack); }
const bad = results.filter(([, c]) => !c).length; console.log(`\n${results.length - bad}/${results.length} checks`); done(bad ? 1 : 0);
