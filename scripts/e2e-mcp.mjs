#!/usr/bin/env node
// Serveur MCP `consigne mcp` (stdio JSON-RPC 2.0) de bout en bout contre le vrai démon : protocole, outils, refus d'écriture,
// socket restreint des agents, demandes en attente + approve/deny en CLI (avec effet réel sur le relais), garde anti-fuite.
// usage : node e2e-mcp.mjs BINAIRE      (valeurs factices TEST_CANARY_* uniquement)
import http from 'node:http'; import https from 'node:https'; import fs from 'node:fs'; import path from 'node:path'; import crypto from 'node:crypto';
import { execFileSync, spawn } from 'node:child_process';
const BIN = process.argv[2]; const ROOT = fs.mkdtempSync(path.join(process.env.TMPDIR || '/tmp', 'e2emcp-')); const STATE = path.join(ROOT, 'state');
const rnd = (n) => crypto.randomBytes(n).toString('hex');
const REAL = { anth: 'sk-ant-api03-TEST_CANARY_SECRET_' + rnd(12), gh: 'ghp_TEST_CANARY_SECRET_' + rnd(12), awsAK: 'AKIATESTCANARY' + rnd(3).toUpperCase().slice(0, 6), awsSK: 'TEST_CANARY_SECRET_aws_' + rnd(10) };
const NEEDLES = Object.values(REAL); const results = [];
const ok = (n, c, d = '') => { results.push([n, !!c]); console.log(`${c ? 'PASS' : 'FAIL'} ${n}${d ? ' — ' + String(d).replace(/\n/g, ' ⏎ ').slice(0, 220) : ''}`); };
const sh = (a) => execFileSync('openssl', a, { cwd: ROOT, stdio: 'pipe' });
sh(['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', 'up.key', '-out', 'up.pem', '-days', '1', '-subj', '/CN=up', '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign', '-addext', 'subjectKeyIdentifier=hash']);
fs.writeFileSync(path.join(ROOT, 'l.ext'), 'subjectAltName=DNS:localhost\nauthorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n');
sh(['req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', 'l.key', '-out', 'l.csr', '-subj', '/CN=localhost']);
sh(['x509', '-req', '-in', 'l.csr', '-CA', 'up.pem', '-CAkey', 'up.key', '-CAcreateserial', '-out', 'l.pem', '-days', '1', '-extfile', 'l.ext']);
const seen = []; const up = https.createServer({ key: fs.readFileSync(path.join(ROOT, 'l.key')), cert: fs.readFileSync(path.join(ROOT, 'l.pem')) }, (q, r) => { const c = []; q.on('data', (d) => c.push(d)); q.on('end', () => { seen.push({ method: q.method, url: q.url, h: q.headers }); r.writeHead(200, { 'content-type': 'application/json' }); r.end(JSON.stringify({ ok: true })); }); });
await new Promise((r) => up.listen(0, '127.0.0.1', r)); const ORIGIN = `https://localhost:${up.address().port}`;
const run = (cmd, args, o = {}) => new Promise((res) => { let out = '', err = ''; const c = spawn(cmd, args, { cwd: ROOT, env: { ...process.env, ...(o.env || {}) }, stdio: ['pipe', 'pipe', 'pipe'] }); c.stdout.on('data', (d) => (out += d)); c.stderr.on('data', (d) => (err += d)); c.on('close', (code) => res({ code, out, err })); c.stdin.end(o.input ?? ''); setTimeout(() => c.kill('SIGKILL'), 60000); });
const B = (a, o) => run(BIN, a.concat(['--state', STATE]), o);
fs.writeFileSync(path.join(ROOT, 'pass'), 'phrase-de-passe-de-test-mcp\n');
await run(BIN, ['init', '--state', STATE, '--passphrase-file', path.join(ROOT, 'pass')]);
const daemon = spawn(BIN, ['serve', '--state', STATE, '--listen', '127.0.0.1:0', '--unknown', 'open', '--passphrase-file', path.join(ROOT, 'pass')], { env: { ...process.env, SSL_CERT_FILE: path.join(ROOT, 'up.pem') }, stdio: ['ignore', 'pipe', 'pipe'] });
let dout = ''; daemon.stdout.on('data', (d) => (dout += d)); daemon.stderr.on('data', (d) => (dout += d));
for (let i = 0; i < 50 && !fs.existsSync(path.join(STATE, 'agent.sock')); i++) await new Promise((r) => setTimeout(r, 100));
await B(['add', 'ANTHROPIC', '--profile', 'anthropic', '--origin', ORIGIN, '--allow-private', '--json'], { input: REAL.anth + '\n' });
await B(['add', 'GITHUB', '--profile', 'github', '--origin', ORIGIN, '--allow-private', '--json'], { input: REAL.gh + '\n' });
const awsAdd = JSON.parse((await B(['add', 'AWSK', '--profile', 'aws', '--origin', ORIGIN, '--allow-private', '--json'], { input: `${REAL.awsAK}\n${REAL.awsSK}\n` })).out);
const FAKES = [JSON.parse((await B(['list', '--json'])).out)].flat().flatMap((m) => [m.fake, ...(m.parts || []).map((p) => p.fake)]).filter(Boolean);

// ---------- client MCP ----------
class Mcp {
  constructor(dir) { this.p = spawn(BIN, ['mcp', '--state', dir], { stdio: ['pipe', 'pipe', 'pipe'] }); this.buf = ''; this.raw = ''; this.err = ''; this.w = new Map(); this.id = 0;
    this.p.stdout.on('data', (d) => { this.raw += d; this.buf += d; let i; while ((i = this.buf.indexOf('\n')) >= 0) { const l = this.buf.slice(0, i); this.buf = this.buf.slice(i + 1); if (!l) continue; let m; try { m = JSON.parse(l); } catch { this.bad = (this.bad || 0) + 1; continue; } this.w.get(m.id)?.(m); } });
    this.p.stderr.on('data', (d) => (this.err += d)); }
  send(obj) { this.p.stdin.write(JSON.stringify(obj) + '\n'); }
  req(method, params) { const id = ++this.id; return new Promise((res) => { this.w.set(id, res); this.send({ jsonrpc: '2.0', id, method, params }); setTimeout(() => res({ timeout: true }), 15000); }); }
  tool(name, args = {}) { return this.req('tools/call', { name, arguments: args }); }
  text(m) { return m.result?.content?.[0]?.text ?? ''; }
  json(m) { try { return JSON.parse(this.text(m)); } catch { return null; } }
}
const mcp = new Mcp(STATE); const allMcp = [mcp];
let m = await mcp.req('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'e2e-agent', version: '1.0' } });
ok('initialize : version négociée, serverInfo, capacité tools', m.result?.protocolVersion === '2025-06-18' && m.result.serverInfo.name === 'consigne' && m.result.capabilities.tools && !m.result.capabilities.resources, JSON.stringify(m.result?.serverInfo));
mcp.send({ jsonrpc: '2.0', method: 'notifications/initialized' });
m = await mcp.req('tools/list');
const tools = m.result?.tools || []; const names = tools.map((t) => t.name).sort();
ok('tools/list : 6 outils de lecture/demande, schémas fermés', names.join() === 'secrets_audit_tail,secrets_list,secrets_profiles,secrets_request_access,secrets_request_status,secrets_status' && tools.every((t) => t.inputSchema.additionalProperties === false), names.join());
ok('tools/list : annotations (lecture seule sauf request_access, jamais destructif)', tools.every((t) => t.annotations.destructiveHint === false) && tools.filter((t) => t.annotations.readOnlyHint).length === 5);
ok('tools/list : aucun outil d\'écriture/déverrouillage/approbation/valeur', !names.some((n) => /add|unlock|lock|approve|deny|reveal|value|rm|delete|import/.test(n)));
m = await mcp.tool('secrets_status'); let j = mcp.json(m);
ok('secrets_status : déverrouillé, 3 secrets, chaîne du journal intacte, aucune phrase de passe', j?.locked === false && j.secrets === 3 && j.audit_chain.ok === true && j.pending_requests === 0 && !mcp.text(m).includes('phrase-de-passe'), mcp.text(m).replace(/\s+/g, ' '));
m = await mcp.tool('secrets_list'); j = mcp.json(m); const t = mcp.text(m);
ok('secrets_list : noms, profils, origines, méthodes autorisées', j?.secrets?.length === 3 && j.secrets.find((s) => s.name === 'ANTHROPIC')?.profile === 'anthropic' && j.secrets.find((s) => s.name === 'GITHUB')?.methods.join() === 'GET,HEAD' && j.secrets.find((s) => s.name === 'AWSK')?.signature === 'aws-sigv4' && j.secrets[0].origins[0] === ORIGIN, t.slice(0, 120).replace(/\n/g, ' '));
ok('secrets_list : ni valeur ni faux jeton', !NEEDLES.some((n) => t.includes(n)) && !FAKES.some((f) => t.includes(f)) && !/"fake"/.test(t));
m = await mcp.tool('secrets_profiles'); j = mcp.json(m);
ok('secrets_profiles : les 8 profils (anthropic openai github qonto stripe fireworks ovh aws)', j?.profiles?.map((p) => p.name).join() === 'anthropic,openai,github,qonto,stripe,fireworks,ovh,aws', j?.profiles?.map((p) => p.name).join());

// ---------- refus d'écriture directe ----------
const refused = []; for (const [n, a] of [['secrets_add', { name: 'X', value: 'v' }], ['secrets_unlock', { passphrase: 'phrase-de-passe-de-test-mcp' }], ['secrets_approve', { id: 'req_0123456789' }], ['secrets_get', { name: 'ANTHROPIC' }], ['secrets_reveal', { name: 'ANTHROPIC' }], ['secrets_remove', { name: 'ANTHROPIC' }]]) refused.push((await mcp.tool(n, a)).error?.code === -32602);
ok('tools/call : outils d\'écriture, de déverrouillage, d\'approbation et de lecture de valeur → erreur -32602', refused.every(Boolean), refused.join());
m = await mcp.tool('secrets_request_access', { secret: 'ANTHROPIC', reason: 'r', methods: ['DELETE'], value: 'x' }); ok('champ « value » refusé sur secrets_request_access (schéma fermé)', m.error?.code === -32602 && /refusé/.test(m.error.message));
m = await mcp.tool('secrets_list', { passphrase: 'x' }); ok('argument « passphrase » refusé partout', m.error?.code === -32602);
for (const meth of ['secrets/write', 'vault/unlock', 'resources/read', 'prompts/list']) { m = await mcp.req(meth, {}); if (m.error?.code !== -32601) ok('méthode JSON-RPC ' + meth + ' inconnue', false, JSON.stringify(m)); }
ok('méthodes JSON-RPC secrets/write, vault/unlock, resources/read : -32601', true);
// socket restreint des agents : le serveur MCP n'a pas d'autre accès ; on vérifie qu'il ne route que le minimum
const sock = (method, p, body) => new Promise((res) => { const q = http.request({ socketPath: path.join(STATE, 'agent.sock'), path: p, method, headers: { 'content-type': 'application/json' } }, (r) => { let b = ''; r.on('data', (d) => (b += d)); r.on('end', () => res({ code: r.statusCode, body: b })); }); q.on('error', () => res({ code: 0, body: '' })); q.end(body); });
const adminRoutes = [['POST', '/v1/unlock'], ['POST', '/v1/lock'], ['POST', '/v1/secrets/EVIL', 'x'], ['DELETE', '/v1/secrets/ANTHROPIC'], ['GET', '/v1/seal-key'], ['POST', '/v1/import/X', 'x'], ['GET', '/v1/ca.pem'], ['GET', '/v1/requests'], ['POST', '/v1/requests/req_0123456789/approve'], ['POST', '/v1/sessions']];
const codes = []; for (const [mth, p, b] of adminRoutes) codes.push((await sock(mth, p, b)).code);
ok('socket des agents : aucune route d\'administration (unlock, lock, add, rm, seal-key, import, ca, liste/approbation des demandes, sessions)', codes.every((c) => c === 404 || c === 405), codes.join());
const adminSock = (method, p, body) => new Promise((res) => { const q = http.request({ socketPath: path.join(STATE, 'admin.sock'), path: p, method }, (r) => { let b = ''; r.on('data', (d) => (b += d)); r.on('end', () => res({ code: r.statusCode, body: b })); }); q.on('error', () => res({ code: 0 })); q.end(body); });
ok('permissions : agent.sock en 0600', (fs.statSync(path.join(STATE, 'agent.sock')).mode & 0o777) === 0o600);

// ---------- demandes d'accès ----------
const PY_POST = `/usr/bin/curl -sS -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $GITHUB_TOKEN" ${ORIGIN}/repos/o/r/issues`;
const RUN = (cmd) => run(BIN, ['run', '--state', STATE, '--quiet', '--', 'sh', '-c', cmd]);
seen.length = 0; let r = await RUN(PY_POST); ok('avant approbation : POST refusé par la règle (lecture seule), rien en amont', r.out.trim() === '403' && seen.length === 0, r.out);
m = await mcp.tool('secrets_request_access', { secret: 'GITHUB', methods: ['POST'], path_prefixes: ['/repos/'], reason: 'ouvrir une issue pour le bug trouvé' }); j = mcp.json(m); const REQ1 = j?.id;
ok('secrets_request_access : demande enregistrée en attente', /^req_[0-9a-f]{10}$/.test(REQ1 || '') && j.status === 'pending' && j.methods.join() === 'POST' && j.client === 'e2e-agent 1.0', mcp.text(m).replace(/\s+/g, ' ').slice(0, 160));
m = await mcp.tool('secrets_request_access', { secret: 'GITHUB', methods: ['post'], path_prefixes: ['/repos/'], reason: 'doublon' }); ok('même demande : même identifiant (pas de doublon)', mcp.json(m)?.id === REQ1);
m = await mcp.tool('secrets_request_access', { secret: 'NOPE', methods: ['POST'], reason: 'x' }); ok('secret inconnu : erreur claire', m.result?.isError === true && /inconnu/.test(mcp.text(m)));
m = await mcp.tool('secrets_request_access', { secret: 'GITHUB', methods: ['GET'], reason: 'x' }); ok('déjà autorisé : refusé sans créer de demande', m.result?.isError === true && /déjà autorisé/.test(mcp.text(m)));
m = await mcp.tool('secrets_request_access', { secret: 'GITHUB', methods: ['TRACE'], reason: 'x' }); ok('méthode inconnue refusée', m.result?.isError === true || m.error);
m = await mcp.tool('secrets_request_access', { secret: 'GITHUB', methods: ['PUT'] }); ok('raison absente refusée', m.error?.code === -32602 || m.result?.isError === true);
m = await mcp.tool('secrets_request_access', { secret: 'GITHUB', methods: ['PUT'], reason: 'ma clé réelle est ' + REAL.gh }); ok('une vraie valeur dans la raison est refusée par le démon (garde exacte), journalisée sans la valeur', m.result?.isError === true && /valeur de secret/.test(mcp.text(m)) && !mcp.text(m).includes(REAL.gh), mcp.text(m).slice(0, 120));
m = await mcp.tool('secrets_request_access', { secret: 'GITHUB', methods: ['PUT'], reason: 'encodée : ' + Buffer.from(REAL.gh).toString('base64') }); ok('…y compris en base64', m.result?.isError === true, mcp.text(m).slice(0, 100));
m = await mcp.tool('secrets_request_access', { secret: 'GITHUB', methods: ['PATCH'], path_prefixes: ['/zzz'], reason: 'texte hostile\u001b[2J\u001b]0;pwned\u0007 ligne\nsuivante ‮ RTL' }); const REQ2 = mcp.json(m)?.id;
r = await B(['requests']); ok('CLI requests : demandes en attente listées, sans séquence d\'échappement de terminal', r.out.includes(REQ1) && r.out.includes(REQ2) && !/[\u001b\u0007‮]/.test(r.out), r.out.split('\n').slice(0, 3).join(' | '));
r = await B(['requests', '--json']); const lj = JSON.parse(r.out); ok('CLI requests --json : stable, prêt pour un relais Telegram / approbations', Array.isArray(lj) && lj.every((x) => x.id && x.secret && x.status === 'pending' && x.created && x.reason !== undefined) && !/[\u001b\u0007]/.test(r.out));
r = await B(['doctor']); ok('doctor : signale les demandes en attente', /demandes d'accès.*en attente/.test(r.out));
r = await B(['approve', REQ1, '--note', 'ok pour cette tâche']); ok('CLI approve : demande approuvée', r.code === 0 && JSON.parse(r.out).status === 'approved', r.out + r.err);
m = await mcp.tool('secrets_request_status', { id: REQ1 }); ok('secrets_request_status : approved, avec la note', mcp.json(m)?.status === 'approved' && mcp.json(m).note === 'ok pour cette tâche');
m = await mcp.tool('secrets_list'); ok('secrets_list : la règle de GITHUB inclut maintenant POST', mcp.json(m).secrets.find((s) => s.name === 'GITHUB').methods.includes('POST'));
seen.length = 0; r = await RUN(PY_POST); ok('après approbation : POST /repos/… passe, vraie clé injectée', r.out.trim() === '200' && seen.at(-1)?.h.authorization === 'Bearer ' + REAL.gh, r.out);
const GETV2 = `/usr/bin/curl -sS -o /dev/null -w '%{http_code}' -H "x-api-key: $ANTHROPIC_API_KEY" ${ORIGIN}/v2/models`;
seen.length = 0; r = await RUN(GETV2); ok('chemin : /v2/ hors du préfixe /v1/ du profil anthropic → refusé avant approbation', r.out.trim() === '403' && seen.length === 0, r.out);
m = await mcp.tool('secrets_request_access', { secret: 'ANTHROPIC', path_prefixes: ['/v2/'], reason: 'nouvelle version de l\'API' }); const REQ3 = mcp.json(m)?.id;
await B(['approve', REQ3]); seen.length = 0; r = await RUN(GETV2); ok('après approbation d\'un préfixe de chemin : /v2/ passe, vraie clé injectée, /v3/ toujours refusé', r.out.trim() === '200' && seen.at(-1)?.h['x-api-key'] === REAL.anth && (await RUN(GETV2.replace('/v2/', '/v3/'))).out.trim() === '403', r.out);
r = await B(['approve', REQ1]); ok('approve deux fois : refusé', r.code !== 0 && /déjà traitée/.test(r.err));
r = await B(['deny', REQ2, '--note', 'non']); ok('CLI deny : demande refusée', r.code === 0 && JSON.parse(r.out).status === 'denied', r.out);
m = await mcp.tool('secrets_request_status', { id: REQ2 }); ok('secrets_request_status : denied', mcp.json(m)?.status === 'denied');
r = await B(['approve', 'req_ffffffffff']); ok('demande inconnue : erreur', r.code !== 0);
// plafond de demandes en attente
let last; for (let i = 0; i < 52; i++) { last = await mcp.tool('secrets_request_access', { secret: 'GITHUB', methods: ['DELETE'], path_prefixes: ['/p' + i], reason: 'flood ' + i }); }
ok('plafond : au plus 50 demandes en attente', last.result?.isError === true && /trop de demandes/.test(mcp.text(last)), mcp.text(last).slice(0, 100));
// journal
m = await mcp.tool('secrets_audit_tail', { n: 100 }); const ent = mcp.json(m)?.entries || []; const txtA = mcp.text(m);
ok('secrets_audit_tail : événements request / request-approved / request-denied, chaîne (prev/hash), sans valeur', ent.some((e) => e.result === 'request') && ent.some((e) => e.result === 'request-approved') && ent.some((e) => e.result === 'request-denied') && ent.every((e) => e.hash && e.prev) && !NEEDLES.some((n) => txtA.includes(n)) && !FAKES.some((f) => txtA.includes(f)), ent.length + ' entrées');
ok('journal : refus des valeurs dans les demandes tracé (leak-guard)', ent.some((e) => e.result === 'leak-guard'));
r = await B(['verify-log']); ok('journal : chaîne intacte après demandes et décisions', r.code === 0, r.out.trim());
m = await mcp.tool('secrets_audit_tail', { n: 0 }); ok('secrets_audit_tail : n hors bornes refusé', m.error?.code === -32602);
// robustesse du protocole
mcp.p.stdin.write('{"jsonrpc":"2.0","id":777,"method":"tools/call","params":{"name":"secrets_list"\n'); mcp.p.stdin.write('x'.repeat(1.2 * 1024 * 1024) + '\n');
m = await mcp.req('ping'); ok('JSON tronqué et ligne géante : le serveur reste vivant', m.result && !m.timeout);
// ---------- non-fuite ----------
const all = mcp.raw + '\n' + mcp.err; ok('0 fuite : aucune vraie valeur ni faux jeton dans TOUTES les réponses MCP (stdout) ni stderr', !NEEDLES.some((n) => all.includes(n)) && !FAKES.some((f) => all.includes(f)), NEEDLES.filter((n) => all.includes(n)).map((n) => n.slice(0, 14)).join());
ok('stdout MCP : uniquement du JSON-RPC (une ligne = un objet)', !mcp.bad);
const st = fs.readdirSync(STATE).map((f) => path.join(STATE, f)); const leak = []; for (const f of st) { let b; try { b = fs.readFileSync(f, 'latin1'); } catch { continue; } for (const n of NEEDLES) if (b.includes(n)) leak.push(path.basename(f)); }
ok('0 fuite : dossier d\'état (requests.json, journal, coffre chiffré…)', leak.length === 0, leak.join());
ok('0 fuite : sortie du démon', !NEEDLES.some((n) => dout.includes(n)));
ok('requests.json : droits 0600, sans valeur', (fs.statSync(path.join(STATE, 'requests.json')).mode & 0o777) === 0o600);
// ---------- coffre verrouillé / démon arrêté ----------
await B(['lock']); m = await mcp.tool('secrets_request_access', { secret: 'GITHUB', methods: ['PUT'], reason: 'x' }); ok('coffre verrouillé : la demande est refusée (l\'humain doit déverrouiller)', m.result?.isError === true && /verrouillé/.test(mcp.text(m)));
m = await mcp.tool('secrets_status'); ok('coffre verrouillé : status l\'indique, 0 secret en mémoire', mcp.json(m)?.locked === true && mcp.json(m).secrets === 0);
await B(['unlock', '--passphrase-file', path.join(ROOT, 'pass')]);
daemon.kill('SIGTERM'); const code = await new Promise((res) => { daemon.on('exit', (c) => res(c)); setTimeout(() => res('timeout'), 5000); });
ok('SIGTERM : démon arrêté proprement, agent.sock supprimé', code === 0 && !fs.existsSync(path.join(STATE, 'agent.sock')), String(code));
m = await mcp.tool('secrets_status'); ok('démon arrêté : outils en erreur claire (isError), pas de plantage', m.result?.isError === true && /injoignable/.test(mcp.text(m)));
m = await mcp.req('initialize', { protocolVersion: '1999-01-01', clientInfo: { name: 'z' } }); ok('version de protocole inconnue : le serveur répond avec la sienne', m.result?.protocolVersion === '2025-06-18');
mcp.p.stdin.end(); const mexit = await new Promise((res) => { mcp.p.on('exit', (c) => res(c)); setTimeout(() => res('timeout'), 5000); }); ok('fin de l\'entrée : le serveur MCP quitte (code 0)', mexit === 0, String(mexit));
up.close(); const pass = results.filter((x) => x[1]).length; console.log(`\n# e2e-mcp : ${pass}/${results.length} PASS`);
fs.rmSync(ROOT, { recursive: true, force: true }); process.exit(pass === results.length ? 0 : 1);
