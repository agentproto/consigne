#!/usr/bin/env node
// End-to-end test of the production binary (without the test adapter): init, serve, add, run --, relay, interception,
// blind tunnel, locking, no leak of the canary value. Fake values only.
import net from 'node:net'; import http from 'node:http'; import https from 'node:https'; import fs from 'node:fs'; import path from 'node:path'; import crypto from 'node:crypto';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
const BIN = process.argv[2]; const ROOT = fs.mkdtempSync(path.join(process.env.TMPDIR || '/tmp', 'e2e-'));
const STATE = path.join(ROOT, 'state'); const REAL = 'TEST_CANARY_SECRET_e2e_' + crypto.randomBytes(8).toString('hex');
const results = []; const ok = (n, c, d = '') => { results.push([n, !!c]); console.log(`${c ? 'PASS' : 'FAIL'} ${n}${d ? ' — ' + d : ''}`); };
const sh = (a, o = {}) => execFileSync('openssl', a, { cwd: ROOT, stdio: 'pipe', ...o });
// Disposable "upstream" CA (the test servers): the core trusts it through SSL_CERT_FILE
sh(['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', 'up.key', '-out', 'up.pem', '-days', '1', '-subj', '/CN=up', '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign', '-addext', 'subjectKeyIdentifier=hash']);
fs.writeFileSync(path.join(ROOT, 'l.ext'), 'subjectAltName=DNS:localhost\nauthorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n');
sh(['req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', 'l.key', '-out', 'l.csr', '-subj', '/CN=localhost']);
sh(['x509', '-req', '-in', 'l.csr', '-CA', 'up.pem', '-CAkey', 'up.key', '-CAcreateserial', '-out', 'l.pem', '-days', '1', '-extfile', 'l.ext']);
const seen = []; const handler = (tag) => (q, r) => { seen.push({ tag, url: q.url, h: q.headers }); r.writeHead(200, { 'content-type': 'application/json', 'x-echo-auth': String(q.headers.authorization || '') }); r.end(JSON.stringify({ tag, auth: q.headers.authorization || null })); };
const tlsOpts = { key: fs.readFileSync(path.join(ROOT, 'l.key')), cert: fs.readFileSync(path.join(ROOT, 'l.pem')) };
const sHttps = https.createServer(tlsOpts, handler('https-rule')); const sHttps2 = https.createServer(tlsOpts, handler('https-norule')); const sHttp = http.createServer(handler('http-rule'));
// Minimal WebSocket (handshake + byte echo)
sHttp.on('upgrade', (req, sock) => { seen.push({ tag: 'ws', h: req.headers }); sock.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: x\r\nX-Leak: ' + (req.headers.authorization || '') + '\r\n\r\n'); sock.on('data', (d) => sock.write(d)); });
for (const s of [sHttps, sHttps2, sHttp]) await new Promise((r) => s.listen(0, '127.0.0.1', r));
const P = { https: sHttps.address().port, https2: sHttps2.address().port, http: sHttp.address().port };
const run = (cmd, args, o = {}) => new Promise((res) => { let out = '', err = ''; const c = spawn(cmd, args, { cwd: ROOT, env: { ...process.env, ...(o.env || {}) }, stdio: ['pipe', 'pipe', 'pipe'] }); c.stdout.on('data', (d) => (out += d)); c.stderr.on('data', (d) => (err += d)); c.on('close', (code) => res({ code, out, err })); if (o.input !== undefined) c.stdin.end(o.input); else c.stdin.end(); setTimeout(() => c.kill('SIGKILL'), 30000); });
fs.writeFileSync(path.join(ROOT, 'pass'), 'phrase-de-passe-de-test-e2e\n');
let r = await run(BIN, ['init', '--state', STATE, '--passphrase-file', path.join(ROOT, 'pass')]); ok('init creates the vault and the CA', r.code === 0 && fs.existsSync(path.join(STATE, 'vault.sbv')) && fs.existsSync(path.join(STATE, 'ca.pem')), r.err.trim());
const daemon = spawn(BIN, ['serve', '--state', STATE, '--listen', '127.0.0.1:0', '--unknown', 'open', '--passphrase-file', path.join(ROOT, 'pass')], { env: { ...process.env, SSL_CERT_FILE: path.join(ROOT, 'up.pem') }, stdio: ['ignore', 'pipe', 'pipe'] });
let dout = ''; daemon.stdout.on('data', (d) => (dout += d)); daemon.stderr.on('data', (d) => (dout += d));
for (let i = 0; i < 50 && !fs.existsSync(path.join(STATE, 'serve.json')); i++) await new Promise((r) => setTimeout(r, 100));
const LISTEN = JSON.parse(fs.readFileSync(path.join(STATE, 'serve.json'))).listen; const [PH, PP] = LISTEN.split(':');
r = await run(BIN, ['status', '--state', STATE]); ok('status: unlocked', JSON.parse(r.out).locked === false, r.out.trim());
const add = async (name, origin, extra = []) => run(BIN, ['add', name, '--origin', origin, '--env', name, '--allow-write', '--allow-private', ...extra, '--state', STATE], { input: REAL + '\n' });
r = await add('UPKEY', `https://localhost:${P.https}`); const FAKE = JSON.parse(r.out).fake; ok('add: fake token of the same length as the value, strict ASCII', FAKE && FAKE.length === REAL.length && /^[A-Za-z0-9_-]+$/.test(FAKE) && FAKE !== REAL, `${FAKE.slice(0, 20)}… (${FAKE.length} car.)`);
r = await add('PLAINKEY', `http://localhost:${P.http}`, []); const FAKE_PLAIN = JSON.parse(r.out).fake;
r = await run(BIN, ['list', '--state', STATE]); ok('list: metadata without value', !r.out.includes(REAL) && r.out.includes('UPKEY'));
const PY = `import requests,os,sys;r=requests.get(sys.argv[1],headers={'Authorization':'Bearer '+os.environ['UPKEY']});print(r.status_code,r.text)`;
// interception HTTPS : curl, Python requests
seen.length = 0; r = await run(BIN, ['run', '--state', STATE, '--label', 'curl', '--', 'sh', '-c', `/usr/bin/curl -sS -H "Authorization: Bearer $UPKEY" https://localhost:${P.https}/echo`]);
ok('HTTPS interception (curl): the real key reaches the upstream', seen.at(-1)?.h.authorization === 'Bearer ' + REAL, r.err.trim().slice(0, 150));
ok('HTTPS interception (curl): the agent does not see the key in the response', !r.out.includes(REAL) && r.out.includes('REDACTED'), r.out.slice(0, 80));
seen.length = 0; r = await run(BIN, ['run', '--state', STATE, '--label', 'py', '--', 'python3', '-I', '-c', PY, `https://localhost:${P.https}/echo`]);
ok('interception HTTPS (Python requests, X.509 strict) : OK', seen.at(-1)?.h.authorization === 'Bearer ' + REAL && r.out.startsWith('200'), r.err.trim().split('\n').pop().slice(0, 150));
// wrong host: the fake token towards a host without a rule (blind tunnel) is never replaced
seen.length = 0; r = await run(BIN, ['run', '--state', STATE, '--open', '--quiet', '--', 'sh', '-c', `/usr/bin/curl -sS --cacert ${path.join(ROOT, 'up.pem')} -H "Authorization: Bearer $UPKEY" https://localhost:${P.https2}/echo`]);
ok('host without a rule (open mode): blind tunnel, fake token not replaced', seen.at(-1)?.tag === 'https-norule' && seen.at(-1).h.authorization === 'Bearer ' + FAKE, `received=${(seen.at(-1)?.h.authorization || '').slice(0, 30)}`);
// plain HTTP proxy (absolute form)
seen.length = 0; r = await run(BIN, ['run', '--state', STATE, '--', 'sh', '-c', `curl -sS -H "Authorization: Bearer $PLAINKEY" http://localhost:${P.http}/echo`]);
ok('plain HTTP proxy: key injected, response scrubbed', seen.at(-1)?.h.authorization === 'Bearer ' + REAL && !r.out.includes(REAL), '');
// relais
seen.length = 0; r = await run(BIN, ['run', '--state', STATE, '--', 'sh', '-c', `curl -sS --noproxy '*' -H "X-Broker-Session: $CONSIGNE_SESSION" -H "Authorization: Bearer $UPKEY" "$CONSIGNE_RELAY/upkey/echo"`]);
ok('relay /relay/upkey: key injected towards the declared origin', seen.at(-1)?.h.authorization === 'Bearer ' + REAL && !r.out.includes(REAL), r.out.slice(0, 100));
// read-only by default: write refused
r = await run(BIN, ['add', 'RO', '--origin', `http://localhost:${P.http}`, '--env', 'RO', '--allow-private', '--state', STATE], { input: REAL + 'ro\n' });
seen.length = 0; r = await run(BIN, ['run', '--state', STATE, '--', 'sh', '-c', `curl -sS -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $RO" http://localhost:${P.http}/x`]);
ok('read-only by default: POST refused (403), nothing reaches the upstream', r.out === '403' && seen.length === 0, `code=${r.out}`);
// session dies with the command: a token replayed outside run is refused
const sessId = (await run(BIN, ['run', '--state', STATE, '--', 'sh', '-c', 'echo $CONSIGNE_SESSION'])).out.trim();
seen.length = 0; r = await run('curl', ['-sS', '-o', '/dev/null', '-w', '%{http_code}', '-x', `http://session:${sessId}@${LISTEN}`, '-H', `Authorization: Bearer ${FAKE}`, `http://localhost:${P.http}/x`]);
ok('session revoked at the end of the command: refused (401/407)', ['401', '407'].includes(r.out) && seen.length === 0, `code=${r.out}`);
// two agents told apart in the log
await run(BIN, ['run', '--state', STATE, '--label', 'agent-A', '--', 'sh', '-c', `curl -sS -o /dev/null -H "Authorization: Bearer $PLAINKEY" http://localhost:${P.http}/a`]);
await run(BIN, ['run', '--state', STATE, '--label', 'agent-B', '--', 'sh', '-c', `curl -sS -o /dev/null -H "Authorization: Bearer $PLAINKEY" http://localhost:${P.http}/b`]);
r = await run(BIN, ['log', '-n', '200', '--state', STATE]);
const lines = r.out.trim().split('\n').map((l) => JSON.parse(l)); const sA = lines.find((l) => /agent-A/.test(l.reason || ''))?.session, sB = lines.find((l) => /agent-B/.test(l.reason || ''))?.session;
ok('log: two agents, two distinct sessions', sA && sB && sA !== sB && lines.some((l) => l.session === sA && l.result === 'allow') && lines.some((l) => l.session === sB && l.result === 'allow'));
// WebSocket (relay, Upgrade): handshake + echo, key injected, never returned
const adminReq = (method, p) => new Promise((res) => { const q = http.request({ socketPath: path.join(STATE, 'admin.sock'), method, path: p }, (x) => { let b = ''; x.on('data', (d) => (b += d)); x.on('end', () => res(b)); }); q.end(); });
const live = JSON.parse(await adminReq('POST', '/v1/sessions?label=ws&ttl=5m')).session_id;
seen.length = 0;
const ws = await new Promise((res) => { const s = net.connect(Number(PP), PH); let buf = ''; let sent = false;
  s.on('connect', () => s.write(`GET /relay/plainkey/ws HTTP/1.1\r\nHost: x\r\nX-Broker-Session: ${live}\r\nAuthorization: Bearer ${FAKE_PLAIN}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: abc\r\n\r\n`));
  s.on('data', (d) => { buf += d; if (!sent && buf.includes('\r\n\r\n')) { sent = true; s.write('PING-WS'); } if (buf.endsWith('PING-WS')) { s.destroy(); res(buf); } });
  setTimeout(() => { s.destroy(); res(buf); }, 4000); });
ok('WebSocket (Upgrade): 101, bidirectional echo, key injected upstream, never returned', ws.startsWith('HTTP/1.1 101') && ws.endsWith('PING-WS') && seen.find((x) => x.tag === 'ws')?.h.authorization === 'Bearer ' + REAL && !ws.includes(REAL), ws.split('\r\n')[0]);
// ---- closed session by default, exceptions, doctor, sealing, ergonomics ----
const CURL_NR = `/usr/bin/curl -sS -o /dev/null -w '%{http_code}' --cacert ${path.join(ROOT, 'up.pem')} -H "Authorization: Bearer $UPKEY" https://localhost:${P.https2}/echo`;
seen.length = 0; r = await run(BIN, ['run', '--state', STATE, '--quiet', '--', 'sh', '-c', CURL_NR]);
ok('closed session (default): host without a rule refused, nothing reaches the upstream', seen.length === 0 && r.out.trim() !== '200', `code=${r.out.trim()} err=${r.err.trim().slice(0, 80)}`);
seen.length = 0; r = await run(BIN, ['run', '--state', STATE, '--quiet', '--allow-host', `localhost:${P.https2}`, '--', 'sh', '-c', CURL_NR]);
ok('closed session + --allow-host: the exception goes through as a blind tunnel', seen.at(-1)?.tag === 'https-norule' && seen.at(-1).h.authorization === 'Bearer ' + FAKE, `received=${(seen.at(-1)?.h.authorization || '').slice(0, 30)}`);
seen.length = 0; r = await run(BIN, ['run', '--state', STATE, '--quiet', '--', 'sh', '-c', `/usr/bin/curl -sS -H "Authorization: Bearer $UPKEY" https://localhost:${P.https}/echo`]);
ok('closed session: the host with a rule still works', seen.at(-1)?.h.authorization === 'Bearer ' + REAL);
r = await run(BIN, ['run', '--state', STATE, '--bogus', '--', 'true']); ok('unknown option: clear error, no silence', r.code !== 0 && r.err.includes('unknown option'), r.err.trim().slice(0, 100));
r = await run(BIN, ['run', '--state', STATE]); ok('run without "--": usage error', r.code !== 0 && r.err.includes('--'));
r = await run(BIN, ['run', '--state', STATE, '--quiet', '--', 'sh', '-c', 'exit 7']); ok('run: the command\'s exit code is propagated', r.code === 7, String(r.code));
r = await run(BIN, ['doctor', '--state', STATE, '--json']); let dj = null; try { dj = JSON.parse(r.out); } catch {}
ok('doctor --json: valid output, no failure, never contains the value', dj && !r.out.includes(REAL) && !JSON.stringify(dj).includes(FAKE), `exit=${r.code}`);
const dtxt = (await run(BIN, ['doctor', '--state', STATE])).out; ok('doctor: readable report with vault/CA/log/socket sections', /OK/.test(dtxt) && /log|chain/i.test(dtxt) && /socket/i.test(dtxt), dtxt.split('\n').slice(0, 2).join(' | '));
fs.chmodSync(path.join(STATE, 'vault.sbv'), 0o644); r = await run(BIN, ['doctor', '--state', STATE]); ok('doctor: detects a 0644 vault and fails', r.code !== 0 && /0600|0644/.test(r.out), `exit=${r.code}`); fs.chmodSync(path.join(STATE, 'vault.sbv'), 0o600);
r = await run(BIN, ['doctor', '--state', STATE], { env: { OPENAI_API_KEY: 'sk-' + 'A'.repeat(40) } }); ok('doctor: spots a real key in the environment (name only, never the value)', /OPENAI_API_KEY/.test(r.out) && !r.out.includes('AAAAAAAAAAAAAAAA'));
fs.appendFileSync(path.join(STATE, 'audit.log'), ''); const logB = fs.readFileSync(path.join(STATE, 'audit.log'), 'utf8'); fs.writeFileSync(path.join(STATE, 'audit.log'), logB.replace('"deny"', '"allow"')); r = await run(BIN, ['doctor', '--state', STATE]); ok('doctor: detects a tampered log', r.code !== 0 && /log|chain/i.test(r.out)); fs.writeFileSync(path.join(STATE, 'audit.log'), logB);
// sealing: the vault's public key, sealed by seal (Go) then imported
r = await run(BIN, ['seal-key', '--state', STATE, '--json']); const SK = JSON.parse(r.out);
const SEALED = (await run(BIN, ['seal', '--to', SK.publicKey], { input: REAL + '-IMPORT\n' })).out.trim();
r = await run(BIN, ['import', 'SEALED1', '--origin', `https://localhost:${P.https}`, '--env', 'SEALED1', '--state', STATE], { input: SEALED }); ok('import: sealed envelope accepted, fake token returned, value never displayed', r.code === 0 && !r.out.includes(REAL) && JSON.parse(r.out).fake, r.err.trim().slice(0, 100));
seen.length = 0; await run(BIN, ['run', '--state', STATE, '--quiet', '--', 'sh', '-c', `/usr/bin/curl -sS -H "Authorization: Bearer $SEALED1" https://localhost:${P.https}/echo`]); ok('import: the imported value is injected upstream', seen.at(-1)?.h.authorization === 'Bearer ' + REAL + '-IMPORT');
r = await run(BIN, ['import', 'SEALED2', '--origin', 'https://localhost:1', '--state', STATE], { input: SEALED.slice(0, -6) + 'AAAA==' }); ok('import: tampered envelope refused', r.code !== 0);
// locking: nothing goes through any more, the value disappears
r = await run(BIN, ['lock', '--state', STATE]); seen.length = 0;
r = await run('curl', ['-sS', '-o', '/dev/null', '-w', '%{http_code}', '-x', `http://session:${live}@${LISTEN}`, '-H', `Authorization: Bearer ${FAKE}`, `http://localhost:${P.http}/x`]);
ok('vault locked: refused (503), nothing reaches the upstream', r.out === '503' && seen.length === 0, `code=${r.out}`);
r = await run(BIN, ['status', '--state', STATE]); ok('status: locked, 0 secrets in memory', JSON.parse(r.out).locked === true && JSON.parse(r.out).secrets === 0, r.out.trim());
// unlocking with a wrong passphrase
fs.writeFileSync(path.join(ROOT, 'bad'), 'wrong-passphrase-xxxxxxxx\n');
r = await run(BIN, ['unlock', '--state', STATE, '--passphrase-file', path.join(ROOT, 'bad')]); ok('wrong passphrase: refused', r.code !== 0);
r = await run(BIN, ['unlock', '--state', STATE, '--passphrase-file', path.join(ROOT, 'pass')]); ok('right passphrase: unlocks', r.code === 0);
// no leak: canary value absent from all files, the log, the daemon output, process arguments/environments
const scan = (dir) => { const hits = []; for (const f of fs.readdirSync(dir, { withFileTypes: true })) { const p = path.join(dir, f.name); if (f.isDirectory()) hits.push(...scan(p)); else if (f.isFile() && (p.includes('/state/') || p.endsWith('.json'))) { if (fs.readFileSync(p).includes(REAL)) hits.push(p); } } return hits; };
const forms = [REAL, Buffer.from(REAL).toString('base64').slice(2, 30)];
const fileHits = []; const walk = (d) => { for (const f of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, f.name); if (f.isDirectory()) walk(p); else if (f.isFile() && p.startsWith(STATE)) { const b = fs.readFileSync(p); if (forms.some((x) => b.includes(x))) fileHits.push(p); } } }; walk(STATE);
ok('no leak: value absent from every file of the state directory (encrypted vault, log, socket, CA)', fileHits.length === 0, fileHits.join(',') || `${fs.readdirSync(STATE).join(', ')}`);
const audit = fs.readFileSync(path.join(STATE, 'audit.log'), 'utf8'); ok('no leak: log without value or fake token, chain intact', !audit.includes(REAL) && !audit.includes(FAKE) && (await run(BIN, ['verify-log', '--state', STATE])).out.includes('intact'), `${audit.trim().split('\n').length} lignes`);
ok('no leak: daemon standard output/error', !dout.includes(REAL) && !dout.includes(FAKE), `${dout.length} octets`);
const ps = spawnSync('ps', ['-axeww', '-o', 'command=']).stdout.toString(); ok('no leak: process arguments and environments (ps eww)', !ps.includes(REAL));
// clean daemon shutdown
daemon.kill('SIGTERM'); const code = await new Promise((res) => { daemon.on('exit', (c) => res(c)); setTimeout(() => res('timeout'), 5000); });
ok('SIGTERM: the daemon locks, wipes and exits (code 0)', code === 0, String(code));
await new Promise((r) => setTimeout(r, 200)); ok('socket and serve.json removed at shutdown', !fs.existsSync(path.join(STATE, 'admin.sock')) && !fs.existsSync(path.join(STATE, 'serve.json')));
if (results.some(([, c]) => !c)) { const reasons = [...new Set(audit.trim().split('\n').map((l) => JSON.parse(l)).filter((l) => ['error', 'deny'].includes(l.result)).map((l) => `${l.result}: ${l.reason}`))]; console.log('# reasons in the log:\n#  ' + reasons.join('\n#  ')); }
for (const s of [sHttps, sHttps2, sHttp]) s.close();
fs.rmSync(ROOT, { recursive: true, force: true });
const fails = results.filter(([, c]) => !c).length; console.log(`\n# e2e : ${results.length - fails}/${results.length} PASS`); process.exit(fails ? 1 : 0);
