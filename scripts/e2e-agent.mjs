#!/usr/bin/env node
// Proof of the agent path (agent.sock): run, exec and fill pass; administration is refused; everything is logged as "agent".
// Only one system user here: the path is forced with --agent and CONSIGNE_AGENT_SOCK (isolation by a dedicated user
// is part of the installation). Fake TEST_CANARY_* values. No external request.
// usage: node e2e-agent.mjs BINARY          (TMPDIR: working directory)
import http from 'node:http'; import fs from 'node:fs'; import os from 'node:os'; import path from 'node:path'; import crypto from 'node:crypto';
import { execFileSync, spawn } from 'node:child_process';
const BIN = process.argv[2]; if (!BIN) { console.error('usage : node e2e-agent.mjs BINAIRE'); process.exit(2); }
const ROOT = fs.mkdtempSync(path.join(process.env.TMPDIR || os.tmpdir(), 'e2e-agent-')); const STATE = path.join(ROOT, 'state');
const CANARY = 'TEST_CANARY_SECRET_' + crypto.randomBytes(10).toString('hex');
const results = []; const ok = (n, c, d = '') => { results.push([n, !!c]); console.log(`${c ? 'PASS' : 'FAIL'} ${n}${d ? ' — ' + String(d).replace(/\n/g, ' ⏎ ').slice(0, 170) : ''}`); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const withState = (a) => { const i = a.indexOf('--'); return i < 0 ? [...a, '--state', STATE] : [...a.slice(0, i), '--state', STATE, ...a.slice(i)]; };
// CONSIGNE_TRUST_SOCK=1: in THIS test only (working directory under a volume whose parents are writable); never by default.
const run = (args, input, env = {}) => { try { return { code: 0, out: execFileSync(BIN, withState(args), { input, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'], env: { ...process.env, CONSIGNE_TRUST_SOCK: '1', ...env } }) }; } catch (e) { return { code: e.status, out: String(e.stdout || '') + String(e.stderr || '') }; } };
const PUB = STATE + '.pub'; const SOCK = path.join(PUB, 'agent.sock');
const raw = (method, p, body) => new Promise((res) => { const q = http.request({ socketPath: SOCK, path: p, method, agent: false, headers: { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body || ''), connection: 'close' } }, (r) => { let b = ''; r.on('data', (d) => (b += d)); r.on('end', () => res({ code: r.statusCode, body: b })); }); q.on('error', () => res({ code: 0, body: '' })); q.end(body); });
let srv;
const done = (c) => { try { srv?.kill(); } catch {} try { fs.rmSync(ROOT, { recursive: true, force: true, maxRetries: 5 }); } catch {} process.exit(c); };
try {
  fs.writeFileSync(path.join(ROOT, 'pf'), 'passphrase de test 123\n');
  run(['init', '--passphrase-file', path.join(ROOT, 'pf')]);
  srv = spawn(BIN, ['serve', '--state', STATE, '--passphrase-file', path.join(ROOT, 'pf'), '--listen', '127.0.0.1:0', '--agent-sock-public'], { stdio: 'ignore', env: { ...process.env, CONSIGNE_TRUST_SOCK: '1' } });
  for (let i = 0; i < 50 && !fs.existsSync(SOCK); i++) await sleep(100);
  const mode = (p) => (fs.statSync(p).mode & 0o777).toString(8);
  ok('permissions: state 0700, neighboring public directory 0711, public agent.sock 0666, admin.sock 0600', mode(STATE) === '700' && mode(PUB) === '711' && mode(SOCK) === '666' && mode(path.join(STATE, 'admin.sock')) === '600', [mode(STATE), mode(PUB), mode(SOCK), mode(path.join(STATE, 'admin.sock'))].join(' '));
  ok('pub contains only agent.sock', fs.readdirSync(PUB).join() === 'agent.sock' && !fs.existsSync(path.join(STATE, 'pub')));
  ok('vault.sbv reste 0600', mode(path.join(STATE, 'vault.sbv')) === '600');
  const echo = execFileSync('which', ['echo'], { encoding: 'utf8' }).trim();
  const add = (n, ...f) => run(['add', n, '--origin', 'https://api.example.invalid', ...f], CANARY + '\n');
  ok('add (administration): secret with exact exec-allow + exec-argv', add('svc/acme/test', '--env', 'SVC_KEY', '--exec-allow', echo + ':hi {SECRET}', '--exec-argv').code === 0);
  ok('add: second secret without exec', add('svc/other/test', '--env', 'OTHER_KEY').code === 0);
  const A = ['--agent'], ENV = { CONSIGNE_AGENT_SOCK: SOCK };
  let r = run(['exec', ...A, '--secret', 'svc/acme/test', '--', echo, 'hi', '{svc/acme/test}'], '', ENV);
  ok('exec through agent.sock: accepted, output filtered', r.code === 0 && /\*\*\*/.test(r.out) && !r.out.includes(CANARY), r.out.trim());
  r = run(['exec', ...A, '--secret', 'svc/acme/test', '--', echo, 'autre', '{svc/acme/test}'], '', ENV);
  ok('exec outside the allowlist: refused', r.code !== 0 && /allowlist/.test(r.out), r.out.trim());
  r = run(['exec', ...A, '--secret', 'svc/other/test', '--', echo, 'hi', '{svc/other/test}'], '', ENV);
  ok('exec on a secret without an exec rule: refused', r.code !== 0, r.out.trim());
  r = run(['run', ...A, '--secret', 'svc/acme/test', '--quiet', '--', '/bin/sh', '-c', 'echo "KEY=$SVC_KEY OTHER=${OTHER_KEY:-absent} S=$CONSIGNE_SESSION"'], '', ENV);
  ok('run through agent.sock: fake token provided, out-of-scope secret absent, never the real value', r.code === 0 && /KEY=\S+/.test(r.out) && !r.out.includes(CANARY) && /OTHER=absent/.test(r.out) && /S=sess_/.test(r.out), r.out.trim());
  r = run(['exec', ...A, '--secret', 'svc/acme/test', '--', echo, 'hi', '{svc/acme/test}', 'argument-libre'], '', ENV);
  ok('exec with free arguments: refused through agent.sock', r.code !== 0 && /exact arguments|allowlist/.test(r.out), r.out.trim());
  r = run(['run', ...A, '--open', '--', '/bin/true'], '', ENV);
  ok('run --open through agent.sock: refused', r.code !== 0, r.out.trim());
  for (const [m, p, code] of [['POST', '/v1/secrets/x', 403], ['PUT', '/v1/secrets/svc%2Facme%2Ftest/rule', 403], ['POST', '/v1/secrets/svc%2Facme%2Ftest/rename?to=y', 403], ['POST', '/v1/secrets/svc%2Facme%2Ftest/rotate', 403],
    ['DELETE', '/v1/secrets/svc%2Facme%2Ftest', 403], ['POST', '/v1/requests/req_0000000000/approve', 403], ['POST', '/v1/requests/req_0000000000/deny', 403], ['POST', '/v1/unlock', 403], ['POST', '/v1/lock', 403], ['POST', '/v1/import/x', 403], ['GET', '/v1/profiles', 404], ['GET', '/v1/log', 404], ['GET', '/v1/log?n=100', 404], ['POST', '/v1/requests', 400], ['GET', '/v1/requests/req_0000000000', 404]]) {
    const x = await raw(m, p, '{}'); ok(`${m} ${p.split('?')[0]} -> ${code}`, x.code === code, x.code);
  }
  r = run(['add', 'x', '--origin', 'https://a.example.invalid', '--agent'], 'test-value-1234\n', ENV);
  ok('CLI add --agent: refused on the client side', r.code !== 0 && /unavailable through agent.sock/.test(r.out), r.out.trim());
  ok('the daemon is still unlocked and the secret intact', /svc\/acme\/test/.test(run(['list']).out));
  const log = fs.readFileSync(path.join(STATE, 'audit.log'), 'utf8');
  ok('log: agent path for exec, session, refusals; never the value', /"via":"agent"/.test(log) && /"result":"exec"/.test(log) && /"result":"exec-denied"/.test(log) && /"result":"session"/.test(log) && /"result":"agent-denied"/.test(log) && !log.includes(CANARY) && !log.includes('sess_'));
  ok('chained log intact', run(['verify-log']).code === 0);
} catch (e) { ok('execution', false, e.stack); }
const bad = results.filter(([, c]) => !c).length; console.log(`\n${results.length - bad}/${results.length} checks`); done(bad ? 1 : 0);
