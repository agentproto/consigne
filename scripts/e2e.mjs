#!/usr/bin/env node
// Essai de bout en bout du binaire de production (sans adaptateur d'essai) : init, serve, add, run --, relais, interception,
// tunnel aveugle, verrouillage, non-fuite de la valeur témoin. Valeurs factices uniquement.
import net from 'node:net'; import http from 'node:http'; import https from 'node:https'; import fs from 'node:fs'; import path from 'node:path'; import crypto from 'node:crypto';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
const BIN = process.argv[2]; const ROOT = fs.mkdtempSync(path.join(process.env.TMPDIR || '/tmp', 'e2e-'));
const STATE = path.join(ROOT, 'state'); const REAL = 'TEST_CANARY_SECRET_e2e_' + crypto.randomBytes(8).toString('hex');
const results = []; const ok = (n, c, d = '') => { results.push([n, !!c]); console.log(`${c ? 'PASS' : 'FAIL'} ${n}${d ? ' — ' + d : ''}`); };
const sh = (a, o = {}) => execFileSync('openssl', a, { cwd: ROOT, stdio: 'pipe', ...o });
// AC « amont » jetable (les serveurs de test) : le cœur la fait confiance par SSL_CERT_FILE
sh(['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', 'up.key', '-out', 'up.pem', '-days', '1', '-subj', '/CN=up', '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign', '-addext', 'subjectKeyIdentifier=hash']);
fs.writeFileSync(path.join(ROOT, 'l.ext'), 'subjectAltName=DNS:localhost\nauthorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n');
sh(['req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', 'l.key', '-out', 'l.csr', '-subj', '/CN=localhost']);
sh(['x509', '-req', '-in', 'l.csr', '-CA', 'up.pem', '-CAkey', 'up.key', '-CAcreateserial', '-out', 'l.pem', '-days', '1', '-extfile', 'l.ext']);
const seen = []; const handler = (tag) => (q, r) => { seen.push({ tag, url: q.url, h: q.headers }); r.writeHead(200, { 'content-type': 'application/json', 'x-echo-auth': String(q.headers.authorization || '') }); r.end(JSON.stringify({ tag, auth: q.headers.authorization || null })); };
const tlsOpts = { key: fs.readFileSync(path.join(ROOT, 'l.key')), cert: fs.readFileSync(path.join(ROOT, 'l.pem')) };
const sHttps = https.createServer(tlsOpts, handler('https-rule')); const sHttps2 = https.createServer(tlsOpts, handler('https-norule')); const sHttp = http.createServer(handler('http-rule'));
// WebSocket minimal (poignée de main + écho d'octets)
sHttp.on('upgrade', (req, sock) => { seen.push({ tag: 'ws', h: req.headers }); sock.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: x\r\nX-Leak: ' + (req.headers.authorization || '') + '\r\n\r\n'); sock.on('data', (d) => sock.write(d)); });
for (const s of [sHttps, sHttps2, sHttp]) await new Promise((r) => s.listen(0, '127.0.0.1', r));
const P = { https: sHttps.address().port, https2: sHttps2.address().port, http: sHttp.address().port };
const run = (cmd, args, o = {}) => new Promise((res) => { let out = '', err = ''; const c = spawn(cmd, args, { cwd: ROOT, env: { ...process.env, ...(o.env || {}) }, stdio: ['pipe', 'pipe', 'pipe'] }); c.stdout.on('data', (d) => (out += d)); c.stderr.on('data', (d) => (err += d)); c.on('close', (code) => res({ code, out, err })); if (o.input !== undefined) c.stdin.end(o.input); else c.stdin.end(); setTimeout(() => c.kill('SIGKILL'), 30000); });
fs.writeFileSync(path.join(ROOT, 'pass'), 'phrase-de-passe-de-test-e2e\n');
let r = await run(BIN, ['init', '--state', STATE, '--passphrase-file', path.join(ROOT, 'pass')]); ok('init crée le coffre et l\'AC', r.code === 0 && fs.existsSync(path.join(STATE, 'vault.sbv')) && fs.existsSync(path.join(STATE, 'ca.pem')), r.err.trim());
const daemon = spawn(BIN, ['serve', '--state', STATE, '--listen', '127.0.0.1:0', '--unknown', 'open', '--passphrase-file', path.join(ROOT, 'pass')], { env: { ...process.env, SSL_CERT_FILE: path.join(ROOT, 'up.pem') }, stdio: ['ignore', 'pipe', 'pipe'] });
let dout = ''; daemon.stdout.on('data', (d) => (dout += d)); daemon.stderr.on('data', (d) => (dout += d));
for (let i = 0; i < 50 && !fs.existsSync(path.join(STATE, 'serve.json')); i++) await new Promise((r) => setTimeout(r, 100));
const LISTEN = JSON.parse(fs.readFileSync(path.join(STATE, 'serve.json'))).listen; const [PH, PP] = LISTEN.split(':');
r = await run(BIN, ['status', '--state', STATE]); ok('status : déverrouillé', JSON.parse(r.out).locked === false, r.out.trim());
const add = async (name, origin, extra = []) => run(BIN, ['add', name, '--origin', origin, '--env', name, '--allow-write', '--allow-private', ...extra, '--state', STATE], { input: REAL + '\n' });
r = await add('UPKEY', `https://localhost:${P.https}`); const FAKE = JSON.parse(r.out).fake; ok('add : faux jeton de même longueur que la valeur, ASCII strict', FAKE && FAKE.length === REAL.length && /^[A-Za-z0-9_-]+$/.test(FAKE) && FAKE !== REAL, `${FAKE.slice(0, 20)}… (${FAKE.length} car.)`);
r = await add('PLAINKEY', `http://localhost:${P.http}`, []); const FAKE_PLAIN = JSON.parse(r.out).fake;
r = await run(BIN, ['list', '--state', STATE]); ok('list : métadonnées sans valeur', !r.out.includes(REAL) && r.out.includes('UPKEY'));
const PY = `import requests,os,sys;r=requests.get(sys.argv[1],headers={'Authorization':'Bearer '+os.environ['UPKEY']});print(r.status_code,r.text)`;
// interception HTTPS : curl, Python requests
seen.length = 0; r = await run(BIN, ['run', '--state', STATE, '--label', 'curl', '--', 'sh', '-c', `/usr/bin/curl -sS -H "Authorization: Bearer $UPKEY" https://localhost:${P.https}/echo`]);
ok('interception HTTPS (curl) : la vraie clé arrive à l\'amont', seen.at(-1)?.h.authorization === 'Bearer ' + REAL, r.err.trim().slice(0, 150));
ok('interception HTTPS (curl) : l\'agent ne voit pas la clé dans la réponse', !r.out.includes(REAL) && r.out.includes('REDACTED'), r.out.slice(0, 80));
seen.length = 0; r = await run(BIN, ['run', '--state', STATE, '--label', 'py', '--', 'python3', '-I', '-c', PY, `https://localhost:${P.https}/echo`]);
ok('interception HTTPS (Python requests, X.509 strict) : OK', seen.at(-1)?.h.authorization === 'Bearer ' + REAL && r.out.startsWith('200'), r.err.trim().split('\n').pop().slice(0, 150));
// mauvais hôte : le faux jeton vers un hôte sans règle (tunnel aveugle) n'est jamais remplacé
seen.length = 0; r = await run(BIN, ['run', '--state', STATE, '--open', '--quiet', '--', 'sh', '-c', `/usr/bin/curl -sS --cacert ${path.join(ROOT, 'up.pem')} -H "Authorization: Bearer $UPKEY" https://localhost:${P.https2}/echo`]);
ok('hôte sans règle (mode ouvert) : tunnel aveugle, faux jeton non remplacé', seen.at(-1)?.tag === 'https-norule' && seen.at(-1).h.authorization === 'Bearer ' + FAKE, `reçu=${(seen.at(-1)?.h.authorization || '').slice(0, 30)}`);
// proxy HTTP en clair (forme absolue)
seen.length = 0; r = await run(BIN, ['run', '--state', STATE, '--', 'sh', '-c', `curl -sS -H "Authorization: Bearer $PLAINKEY" http://localhost:${P.http}/echo`]);
ok('proxy HTTP en clair : clé injectée, réponse nettoyée', seen.at(-1)?.h.authorization === 'Bearer ' + REAL && !r.out.includes(REAL), '');
// relais
seen.length = 0; r = await run(BIN, ['run', '--state', STATE, '--', 'sh', '-c', `curl -sS --noproxy '*' -H "X-Broker-Session: $CONSIGNE_SESSION" -H "Authorization: Bearer $UPKEY" "$CONSIGNE_RELAY/upkey/echo"`]);
ok('relais /relay/upkey : clé injectée vers l\'origine déclarée', seen.at(-1)?.h.authorization === 'Bearer ' + REAL && !r.out.includes(REAL), r.out.slice(0, 100));
// lecture seule par défaut : écriture refusée
r = await run(BIN, ['add', 'RO', '--origin', `http://localhost:${P.http}`, '--env', 'RO', '--allow-private', '--state', STATE], { input: REAL + 'ro\n' });
seen.length = 0; r = await run(BIN, ['run', '--state', STATE, '--', 'sh', '-c', `curl -sS -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $RO" http://localhost:${P.http}/x`]);
ok('lecture seule par défaut : POST refusé (403), rien n\'arrive à l\'amont', r.out === '403' && seen.length === 0, `code=${r.out}`);
// session morte avec la commande : un jeton relancé hors run est refusé
const sessId = (await run(BIN, ['run', '--state', STATE, '--', 'sh', '-c', 'echo $CONSIGNE_SESSION'])).out.trim();
seen.length = 0; r = await run('curl', ['-sS', '-o', '/dev/null', '-w', '%{http_code}', '-x', `http://session:${sessId}@${LISTEN}`, '-H', `Authorization: Bearer ${FAKE}`, `http://localhost:${P.http}/x`]);
ok('session révoquée à la fin de la commande : refus (401/407)', ['401', '407'].includes(r.out) && seen.length === 0, `code=${r.out}`);
// deux agents distingués dans le journal
await run(BIN, ['run', '--state', STATE, '--label', 'agent-A', '--', 'sh', '-c', `curl -sS -o /dev/null -H "Authorization: Bearer $PLAINKEY" http://localhost:${P.http}/a`]);
await run(BIN, ['run', '--state', STATE, '--label', 'agent-B', '--', 'sh', '-c', `curl -sS -o /dev/null -H "Authorization: Bearer $PLAINKEY" http://localhost:${P.http}/b`]);
r = await run(BIN, ['log', '-n', '200', '--state', STATE]);
const lines = r.out.trim().split('\n').map((l) => JSON.parse(l)); const sA = lines.find((l) => /agent-A/.test(l.reason || ''))?.session, sB = lines.find((l) => /agent-B/.test(l.reason || ''))?.session;
ok('journal : deux agents, deux sessions distinctes', sA && sB && sA !== sB && lines.some((l) => l.session === sA && l.result === 'allow') && lines.some((l) => l.session === sB && l.result === 'allow'));
// WebSocket (relais, Upgrade) : poignée de main + écho, clé injectée, jamais renvoyée
const adminReq = (method, p) => new Promise((res) => { const q = http.request({ socketPath: path.join(STATE, 'admin.sock'), method, path: p }, (x) => { let b = ''; x.on('data', (d) => (b += d)); x.on('end', () => res(b)); }); q.end(); });
const live = JSON.parse(await adminReq('POST', '/v1/sessions?label=ws&ttl=5m')).session_id;
seen.length = 0;
const ws = await new Promise((res) => { const s = net.connect(Number(PP), PH); let buf = ''; let sent = false;
  s.on('connect', () => s.write(`GET /relay/plainkey/ws HTTP/1.1\r\nHost: x\r\nX-Broker-Session: ${live}\r\nAuthorization: Bearer ${FAKE_PLAIN}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: abc\r\n\r\n`));
  s.on('data', (d) => { buf += d; if (!sent && buf.includes('\r\n\r\n')) { sent = true; s.write('PING-WS'); } if (buf.endsWith('PING-WS')) { s.destroy(); res(buf); } });
  setTimeout(() => { s.destroy(); res(buf); }, 4000); });
ok('WebSocket (Upgrade) : 101, écho bidirectionnel, clé injectée à l\'amont, jamais renvoyée', ws.startsWith('HTTP/1.1 101') && ws.endsWith('PING-WS') && seen.find((x) => x.tag === 'ws')?.h.authorization === 'Bearer ' + REAL && !ws.includes(REAL), ws.split('\r\n')[0]);
// ---- session fermée par défaut, exceptions, doctor, scellement, ergonomie ----
const CURL_NR = `/usr/bin/curl -sS -o /dev/null -w '%{http_code}' --cacert ${path.join(ROOT, 'up.pem')} -H "Authorization: Bearer $UPKEY" https://localhost:${P.https2}/echo`;
seen.length = 0; r = await run(BIN, ['run', '--state', STATE, '--quiet', '--', 'sh', '-c', CURL_NR]);
ok('session fermée (défaut) : hôte sans règle refusé, rien n\'arrive à l\'amont', seen.length === 0 && r.out.trim() !== '200', `code=${r.out.trim()} err=${r.err.trim().slice(0, 80)}`);
seen.length = 0; r = await run(BIN, ['run', '--state', STATE, '--quiet', '--allow-host', `localhost:${P.https2}`, '--', 'sh', '-c', CURL_NR]);
ok('session fermée + --allow-host : l\'exception passe en tunnel aveugle', seen.at(-1)?.tag === 'https-norule' && seen.at(-1).h.authorization === 'Bearer ' + FAKE, `reçu=${(seen.at(-1)?.h.authorization || '').slice(0, 30)}`);
seen.length = 0; r = await run(BIN, ['run', '--state', STATE, '--quiet', '--', 'sh', '-c', `/usr/bin/curl -sS -H "Authorization: Bearer $UPKEY" https://localhost:${P.https}/echo`]);
ok('session fermée : l\'hôte avec règle fonctionne toujours', seen.at(-1)?.h.authorization === 'Bearer ' + REAL);
r = await run(BIN, ['run', '--state', STATE, '--bogus', '--', 'true']); ok('option inconnue : erreur claire, pas de silence', r.code !== 0 && r.err.includes('option inconnue'), r.err.trim().slice(0, 100));
r = await run(BIN, ['run', '--state', STATE]); ok('run sans « -- » : erreur d\'usage', r.code !== 0 && r.err.includes('--'));
r = await run(BIN, ['run', '--state', STATE, '--quiet', '--', 'sh', '-c', 'exit 7']); ok('run : code de sortie de la commande propagé', r.code === 7, String(r.code));
r = await run(BIN, ['doctor', '--state', STATE, '--json']); let dj = null; try { dj = JSON.parse(r.out); } catch {}
ok('doctor --json : sortie valide, aucun échec, ne contient jamais la valeur', dj && !r.out.includes(REAL) && !JSON.stringify(dj).includes(FAKE), `exit=${r.code}`);
const dtxt = (await run(BIN, ['doctor', '--state', STATE])).out; ok('doctor : rapport lisible avec sections coffre/AC/journal/socket', /OK/.test(dtxt) && /journal|chaîne/i.test(dtxt) && /socket/i.test(dtxt), dtxt.split('\n').slice(0, 2).join(' | '));
fs.chmodSync(path.join(STATE, 'vault.sbv'), 0o644); r = await run(BIN, ['doctor', '--state', STATE]); ok('doctor : détecte un coffre en 0644 et sort en échec', r.code !== 0 && /0600|0644/.test(r.out), `exit=${r.code}`); fs.chmodSync(path.join(STATE, 'vault.sbv'), 0o600);
r = await run(BIN, ['doctor', '--state', STATE], { env: { OPENAI_API_KEY: 'sk-' + 'A'.repeat(40) } }); ok('doctor : repère une clé réelle dans l\'environnement (nom seulement, jamais la valeur)', /OPENAI_API_KEY/.test(r.out) && !r.out.includes('AAAAAAAAAAAAAAAA'));
fs.appendFileSync(path.join(STATE, 'audit.log'), ''); const logB = fs.readFileSync(path.join(STATE, 'audit.log'), 'utf8'); fs.writeFileSync(path.join(STATE, 'audit.log'), logB.replace('"deny"', '"allow"')); r = await run(BIN, ['doctor', '--state', STATE]); ok('doctor : détecte un journal altéré', r.code !== 0 && /journal|chaîne/i.test(r.out)); fs.writeFileSync(path.join(STATE, 'audit.log'), logB);
// scellement : clé publique du coffre, scellé par seal (Go) puis importé
r = await run(BIN, ['seal-key', '--state', STATE, '--json']); const SK = JSON.parse(r.out);
const SEALED = (await run(BIN, ['seal', '--to', SK.publicKey], { input: REAL + '-IMPORT\n' })).out.trim();
r = await run(BIN, ['import', 'SEALED1', '--origin', `https://localhost:${P.https}`, '--env', 'SEALED1', '--state', STATE], { input: SEALED }); ok('import : enveloppe scellée acceptée, faux jeton rendu, valeur jamais affichée', r.code === 0 && !r.out.includes(REAL) && JSON.parse(r.out).fake, r.err.trim().slice(0, 100));
seen.length = 0; await run(BIN, ['run', '--state', STATE, '--quiet', '--', 'sh', '-c', `/usr/bin/curl -sS -H "Authorization: Bearer $SEALED1" https://localhost:${P.https}/echo`]); ok('import : la valeur importée est injectée à l\'amont', seen.at(-1)?.h.authorization === 'Bearer ' + REAL + '-IMPORT');
r = await run(BIN, ['import', 'SEALED2', '--origin', 'https://localhost:1', '--state', STATE], { input: SEALED.slice(0, -6) + 'AAAA==' }); ok('import : enveloppe altérée refusée', r.code !== 0);
// verrouillage : plus rien ne passe, la valeur disparaît
r = await run(BIN, ['lock', '--state', STATE]); seen.length = 0;
r = await run('curl', ['-sS', '-o', '/dev/null', '-w', '%{http_code}', '-x', `http://session:${live}@${LISTEN}`, '-H', `Authorization: Bearer ${FAKE}`, `http://localhost:${P.http}/x`]);
ok('coffre verrouillé : refus (503), rien n\'arrive à l\'amont', r.out === '503' && seen.length === 0, `code=${r.out}`);
r = await run(BIN, ['status', '--state', STATE]); ok('status : verrouillé, 0 secret en mémoire', JSON.parse(r.out).locked === true && JSON.parse(r.out).secrets === 0, r.out.trim());
// déverrouillage avec une mauvaise phrase
fs.writeFileSync(path.join(ROOT, 'bad'), 'mauvaise-phrase-xxxxxxxx\n');
r = await run(BIN, ['unlock', '--state', STATE, '--passphrase-file', path.join(ROOT, 'bad')]); ok('mauvaise phrase de passe : refusée', r.code !== 0);
r = await run(BIN, ['unlock', '--state', STATE, '--passphrase-file', path.join(ROOT, 'pass')]); ok('bonne phrase de passe : déverrouille', r.code === 0);
// non-fuite : valeur témoin absente de tous les fichiers, du journal, de la sortie du démon, des arguments/environnements de processus
const scan = (dir) => { const hits = []; for (const f of fs.readdirSync(dir, { withFileTypes: true })) { const p = path.join(dir, f.name); if (f.isDirectory()) hits.push(...scan(p)); else if (f.isFile() && (p.includes('/state/') || p.endsWith('.json'))) { if (fs.readFileSync(p).includes(REAL)) hits.push(p); } } return hits; };
const forms = [REAL, Buffer.from(REAL).toString('base64').slice(2, 30)];
const fileHits = []; const walk = (d) => { for (const f of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, f.name); if (f.isDirectory()) walk(p); else if (f.isFile() && p.startsWith(STATE)) { const b = fs.readFileSync(p); if (forms.some((x) => b.includes(x))) fileHits.push(p); } } }; walk(STATE);
ok('non-fuite : valeur absente de tous les fichiers du dossier d\'état (coffre chiffré, journal, socket, AC)', fileHits.length === 0, fileHits.join(',') || `${fs.readdirSync(STATE).join(', ')}`);
const audit = fs.readFileSync(path.join(STATE, 'audit.log'), 'utf8'); ok('non-fuite : journal sans valeur ni faux jeton, chaîne intacte', !audit.includes(REAL) && !audit.includes(FAKE) && (await run(BIN, ['verify-log', '--state', STATE])).out.includes('intact'), `${audit.trim().split('\n').length} lignes`);
ok('non-fuite : sortie standard/erreur du démon', !dout.includes(REAL) && !dout.includes(FAKE), `${dout.length} octets`);
const ps = spawnSync('ps', ['-axeww', '-o', 'command=']).stdout.toString(); ok('non-fuite : arguments et environnements des processus (ps eww)', !ps.includes(REAL));
// arrêt propre du démon
daemon.kill('SIGTERM'); const code = await new Promise((res) => { daemon.on('exit', (c) => res(c)); setTimeout(() => res('timeout'), 5000); });
ok('SIGTERM : le démon verrouille, efface et quitte (code 0)', code === 0, String(code));
await new Promise((r) => setTimeout(r, 200)); ok('socket et serve.json supprimés à l\'arrêt', !fs.existsSync(path.join(STATE, 'admin.sock')) && !fs.existsSync(path.join(STATE, 'serve.json')));
if (results.some(([, c]) => !c)) { const reasons = [...new Set(audit.trim().split('\n').map((l) => JSON.parse(l)).filter((l) => ['error', 'deny'].includes(l.result)).map((l) => `${l.result}: ${l.reason}`))]; console.log('# raisons au journal :\n#  ' + reasons.join('\n#  ')); }
for (const s of [sHttps, sHttps2, sHttp]) s.close();
fs.rmSync(ROOT, { recursive: true, force: true });
const fails = results.filter(([, c]) => !c).length; console.log(`\n# e2e : ${results.length - fails}/${results.length} PASS`); process.exit(fails ? 1 : 0);
