#!/usr/bin/env node
// Après verrouillage, la valeur témoin n'est plus dans les objets vivants du tas du cœur (vidage du tas Go, build d'essai).
// Limite assumée : ce n'est pas un vidage mémoire du processus (le mode développeur macOS est désactivé ici : lldb/gcore ne peuvent pas s'attacher sans droit administrateur).
import http from 'node:http'; import crypto from 'node:crypto'; import { spawn } from 'node:child_process';
const BIN = process.argv[2]; const port = 20000 + Math.floor(Math.random() * 30000);
const REAL = 'TEST_CANARY_SECRET_mem_' + crypto.randomBytes(8).toString('hex'), FAKE = 'TEST_FAKE_TOKEN_mem_' + crypto.randomBytes(6).toString('hex');
const MASK = crypto.randomBytes(16);
const PLANT = 'TEST_PLANTED_NEEDLE_' + crypto.randomBytes(8).toString('hex');
const up = http.createServer((q, r) => { r.writeHead(200, { 'content-type': 'application/json', 'x-echo': q.headers.authorization || '' }); r.end(JSON.stringify({ auth: q.headers.authorization })); });
await new Promise((r) => up.listen(0, '127.0.0.1', r)); const UP = `good.test:${up.address().port}`;
const proc = spawn(BIN, [], { env: { ...process.env, BROKER_PORT: String(port) }, stdio: 'ignore' });
const call = (p, body, method = 'POST') => new Promise((res, rej) => { const b = Buffer.from(JSON.stringify(body || {})); const q = http.request({ host: '127.0.0.1', port, path: p, method, agent: false, headers: { 'content-length': b.length } }, (x) => { const c = []; x.on('data', (d) => c.push(d)); x.on('end', () => res(Buffer.concat(c).toString())); }); q.on('error', rej); q.end(b); });
const req = (path, session, auth) => new Promise((res) => { const q = http.request({ host: '127.0.0.1', port, path, agent: false, headers: { 'x-broker-session': session, authorization: auth } }, (x) => { x.resume(); x.on('end', () => res(x.statusCode)); }); q.on('error', () => res(0)); q.end(); });
for (let i = 0; i < 50 && !(await call('/_test/capabilities', null, 'GET').then(() => true, () => false)); i++) await new Promise((r) => setTimeout(r, 100));
await call('/_test/setup', { host_overrides: { 'good.test': '127.0.0.1' }, routes: { good: UP }, secrets: [{ name: 'K', real_masked: Buffer.from(REAL).map((b, i) => b ^ MASK[i % 16]).toString('hex'), mask: MASK.toString('hex'), fake: FAKE, allowed_origins: [UP], locations: [{ type: 'header', name: 'authorization', scheme: 'bearer' }], max_occurrences: 1 }] });
const sess = JSON.parse(await call('/_test/session', {})).session_id;
const codes = []; for (let i = 0; i < 40; i++) codes.push(await req('/relay/good/echo?i=' + i, sess, `Bearer ${FAKE}`)); for (let i = 0; i < 10; i++) codes.push(await req('/relay/good/echo', sess, `Bearer ${FAKE}x`));
const halve = (s) => [s.slice(0, Math.floor(s.length / 2)), s.slice(Math.floor(s.length / 2))];
const needles = [REAL, Buffer.from(REAL).toString('base64').slice(2, 26), Buffer.from(REAL).toString('hex').slice(0, 40), PLANT].map(halve);
await call('/_test/plant', { needle: halve(PLANT) });
const before = JSON.parse(await call('/_test/memscan', { needles }));
await call('/_test/lock', {});
const after = JSON.parse(await call('/_test/memscan', { needles }));
const aud = await call('/_test/audit', null, 'GET');
const sum = (h) => needles.slice(0, 3).reduce((a, n) => a + h.hits[n[0]], 0);
console.log(`requêtes : ${codes.filter((c) => c === 200).length} autorisées, ${codes.filter((c) => c >= 400).length} refusées`);
console.log(`vidage du tas AVANT verrouillage : ${before.dump_bytes} octets ; occurrences valeur témoin (3 formes) = ${sum(before)} ; témoin du détecteur = ${before.hits[needles[3][0]]}`);
console.log(`vidage du tas APRÈS verrouillage : ${after.dump_bytes} octets ; occurrences valeur témoin (3 formes) = ${sum(after)} ; témoin du détecteur = ${after.hits[needles[3][0]]}`);
console.log(`journal d'audit (mémoire) contient la valeur ou le faux jeton : ${aud.includes(REAL) || aud.includes(FAKE)}`);
const okDet = before.hits[needles[3][0]] >= 1; const okBefore = sum(before) === 0, okAfter = sum(after) === 0;
proc.kill('SIGTERM'); up.close();
console.log(okDet && okBefore && okAfter && !aud.includes(REAL) ? 'PASS : détecteur valide (témoin planté trouvé), valeur absente du tas avant et après verrouillage' : 'FAIL');
process.exit(okDet && okBefore && okAfter ? 0 : 1);
