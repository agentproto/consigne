#!/usr/bin/env node
// Preuve de la voie agent (agent.sock) : run, exec et fill passent ; l'administration est refusée ; tout est journalisé « agent ».
// Un seul utilisateur système ici : on force la voie avec --agent et CONSIGNE_AGENT_SOCK (l'isolation par utilisateur dédié
// relève de l'installation). Valeurs factices TEST_CANARY_*. Aucune requête externe.
// usage : node e2e-agent.mjs BINAIRE          (TMPDIR : dossier de travail)
import http from 'node:http'; import fs from 'node:fs'; import os from 'node:os'; import path from 'node:path'; import crypto from 'node:crypto';
import { execFileSync, spawn } from 'node:child_process';
const BIN = process.argv[2]; if (!BIN) { console.error('usage : node e2e-agent.mjs BINAIRE'); process.exit(2); }
const ROOT = fs.mkdtempSync(path.join(process.env.TMPDIR || os.tmpdir(), 'e2e-agent-')); const STATE = path.join(ROOT, 'state');
const CANARY = 'TEST_CANARY_SECRET_' + crypto.randomBytes(10).toString('hex');
const results = []; const ok = (n, c, d = '') => { results.push([n, !!c]); console.log(`${c ? 'PASS' : 'FAIL'} ${n}${d ? ' — ' + String(d).replace(/\n/g, ' ⏎ ').slice(0, 170) : ''}`); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const withState = (a) => { const i = a.indexOf('--'); return i < 0 ? [...a, '--state', STATE] : [...a.slice(0, i), '--state', STATE, ...a.slice(i)]; };
// CONSIGNE_TRUST_SOCK=1 : dans CE test seulement (dossier de travail sous un volume dont les parents sont inscriptibles) ; jamais par défaut.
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
  ok('permissions : état 0700, dossier public voisin 0711, agent.sock public 0666, admin.sock 0600', mode(STATE) === '700' && mode(PUB) === '711' && mode(SOCK) === '666' && mode(path.join(STATE, 'admin.sock')) === '600', [mode(STATE), mode(PUB), mode(SOCK), mode(path.join(STATE, 'admin.sock'))].join(' '));
  ok('pub ne contient que agent.sock', fs.readdirSync(PUB).join() === 'agent.sock' && !fs.existsSync(path.join(STATE, 'pub')));
  ok('vault.sbv reste 0600', mode(path.join(STATE, 'vault.sbv')) === '600');
  const echo = execFileSync('which', ['echo'], { encoding: 'utf8' }).trim();
  const add = (n, ...f) => run(['add', n, '--origin', 'https://api.example.invalid', ...f], CANARY + '\n');
  ok('add (administration) : secret avec exec-allow exact + exec-argv', add('svc/acme/test', '--env', 'SVC_KEY', '--exec-allow', echo + ':hi {SECRET}', '--exec-argv').code === 0);
  ok('add : second secret sans exec', add('svc/other/test', '--env', 'OTHER_KEY').code === 0);
  const A = ['--agent'], ENV = { CONSIGNE_AGENT_SOCK: SOCK };
  let r = run(['exec', ...A, '--secret', 'svc/acme/test', '--', echo, 'hi', '{svc/acme/test}'], '', ENV);
  ok('exec par agent.sock : accepté, sortie filtrée', r.code === 0 && /\*\*\*/.test(r.out) && !r.out.includes(CANARY), r.out.trim());
  r = run(['exec', ...A, '--secret', 'svc/acme/test', '--', echo, 'autre', '{svc/acme/test}'], '', ENV);
  ok('exec hors liste blanche : refusé', r.code !== 0 && /liste blanche/.test(r.out), r.out.trim());
  r = run(['exec', ...A, '--secret', 'svc/other/test', '--', echo, 'hi', '{svc/other/test}'], '', ENV);
  ok('exec sur un secret sans règle exec : refusé', r.code !== 0, r.out.trim());
  r = run(['run', ...A, '--secret', 'svc/acme/test', '--quiet', '--', '/bin/sh', '-c', 'echo "KEY=$SVC_KEY OTHER=${OTHER_KEY:-absent} S=$CONSIGNE_SESSION"'], '', ENV);
  ok('run par agent.sock : faux jeton fourni, secret hors portée absent, jamais la vraie valeur', r.code === 0 && /KEY=\S+/.test(r.out) && !r.out.includes(CANARY) && /OTHER=absent/.test(r.out) && /S=sess_/.test(r.out), r.out.trim());
  r = run(['exec', ...A, '--secret', 'svc/acme/test', '--', echo, 'hi', '{svc/acme/test}', 'argument-libre'], '', ENV);
  ok('exec avec arguments libres : refusé par agent.sock', r.code !== 0 && /arguments exacts|liste blanche/.test(r.out), r.out.trim());
  r = run(['run', ...A, '--open', '--', '/bin/true'], '', ENV);
  ok('run --open par agent.sock : refusé', r.code !== 0, r.out.trim());
  for (const [m, p, code] of [['POST', '/v1/secrets/x', 403], ['PUT', '/v1/secrets/svc%2Facme%2Ftest/rule', 403], ['POST', '/v1/secrets/svc%2Facme%2Ftest/rename?to=y', 403], ['POST', '/v1/secrets/svc%2Facme%2Ftest/rotate', 403],
    ['DELETE', '/v1/secrets/svc%2Facme%2Ftest', 403], ['POST', '/v1/requests/req_0000000000/approve', 403], ['POST', '/v1/requests/req_0000000000/deny', 403], ['POST', '/v1/unlock', 403], ['POST', '/v1/lock', 403], ['POST', '/v1/import/x', 403], ['GET', '/v1/profiles', 404], ['GET', '/v1/log', 404], ['GET', '/v1/log?n=100', 404], ['POST', '/v1/requests', 400], ['GET', '/v1/requests/req_0000000000', 404]]) {
    const x = await raw(m, p, '{}'); ok(`${m} ${p.split('?')[0]} -> ${code}`, x.code === code, x.code);
  }
  r = run(['add', 'x', '--origin', 'https://a.example.invalid', '--agent'], 'valeur-de-test-1234\n', ENV);
  ok('CLI add --agent : refusée côté client', r.code !== 0 && /indisponible par agent.sock/.test(r.out), r.out.trim());
  ok('le démon est toujours déverrouillé et le secret intact', /svc\/acme\/test/.test(run(['list']).out));
  const log = fs.readFileSync(path.join(STATE, 'audit.log'), 'utf8');
  ok('journal : voie agent pour exec, session, refus ; jamais la valeur', /"via":"agent"/.test(log) && /"result":"exec"/.test(log) && /"result":"exec-denied"/.test(log) && /"result":"session"/.test(log) && /"result":"agent-denied"/.test(log) && !log.includes(CANARY) && !log.includes('sess_'));
  ok('journal chaîné intact', run(['verify-log']).code === 0);
} catch (e) { ok('exécution', false, e.stack); }
const bad = results.filter(([, c]) => !c).length; console.log(`\n${results.length - bad}/${results.length} contrôles`); done(bad ? 1 : 0);
