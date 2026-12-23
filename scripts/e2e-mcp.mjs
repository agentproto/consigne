#!/usr/bin/env node
// `consigne mcp` MCP server (stdio JSON-RPC 2.0) end to end against the real daemon: protocol, tools, write refusals,
// restricted agent socket, public agent lane (lane_unavailable), pending requests + approve/deny in the CLI (with real effect on the relay), leak guard.
// usage: node e2e-mcp.mjs BINARY      (fake TEST_CANARY_* values only)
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
ok('initialize: negotiated version, serverInfo, tools capability', m.result?.protocolVersion === '2025-06-18' && m.result.serverInfo.name === 'consigne' && m.result.capabilities.tools && !m.result.capabilities.resources, JSON.stringify(m.result?.serverInfo));
mcp.send({ jsonrpc: '2.0', method: 'notifications/initialized' });
m = await mcp.req('tools/list');
const tools = m.result?.tools || []; const names = tools.map((t) => t.name).sort();
ok('tools/list: 9 read/request tools, closed schemas', names.join() === 'secrets_audit_tail,secrets_list,secrets_profiles,secrets_request_access,secrets_request_status,secrets_status,space_names,space_request_access,spaces_list' && tools.every((t) => t.inputSchema.additionalProperties === false), names.join());
ok('tools/list: annotations (read-only except request_access, never destructive)', tools.every((t) => t.annotations.destructiveHint === false) && tools.filter((t) => t.annotations.readOnlyHint).length === 7);
ok('tools/list: no write/unlock/approval/value tool', !names.some((n) => /add|unlock|lock|approve|deny|reveal|value|rm|delete|import/.test(n)));
m = await mcp.tool('secrets_status'); let j = mcp.json(m);
ok('secrets_status: unlocked, 3 secrets, log chain intact, no passphrase', j?.locked === false && j.secrets === 3 && j.audit_chain.ok === true && j.pending_requests === 0 && !mcp.text(m).includes('phrase-de-passe'), mcp.text(m).replace(/\s+/g, ' '));
m = await mcp.tool('secrets_list'); j = mcp.json(m); const t = mcp.text(m);
ok('secrets_list: names, profiles, origins, allowed methods', j?.secrets?.length === 3 && j.secrets.find((s) => s.name === 'ANTHROPIC')?.profile === 'anthropic' && j.secrets.find((s) => s.name === 'GITHUB')?.methods.join() === 'GET,HEAD' && j.secrets.find((s) => s.name === 'AWSK')?.signature === 'aws-sigv4' && j.secrets[0].origins[0] === ORIGIN, t.slice(0, 120).replace(/\n/g, ' '));
ok('secrets_list: neither value nor fake token', !NEEDLES.some((n) => t.includes(n)) && !FAKES.some((f) => t.includes(f)) && !/"fake"/.test(t));
m = await mcp.tool('secrets_profiles'); j = mcp.json(m);
ok('secrets_profiles: the 8 profiles (anthropic openai github qonto stripe fireworks ovh aws)', j?.profiles?.map((p) => p.name).join() === 'anthropic,openai,github,qonto,stripe,fireworks,ovh,aws', j?.profiles?.map((p) => p.name).join());

// ---------- direct write refusals ----------
const refused = []; for (const [n, a] of [['secrets_add', { name: 'X', value: 'v' }], ['secrets_unlock', { passphrase: 'test-passphrase-mcp' }], ['secrets_approve', { id: 'req_0123456789' }], ['secrets_get', { name: 'ANTHROPIC' }], ['secrets_reveal', { name: 'ANTHROPIC' }], ['secrets_remove', { name: 'ANTHROPIC' }]]) refused.push((await mcp.tool(n, a)).error?.code === -32602);
ok('tools/call: write, unlock, approval and value-read tools → error -32602', refused.every(Boolean), refused.join());
m = await mcp.tool('secrets_request_access', { secret: 'ANTHROPIC', reason: 'r', methods: ['DELETE'], value: 'x' }); ok('"value" field refused on secrets_request_access (closed schema)', m.error?.code === -32602 && /refused/.test(m.error.message));
m = await mcp.tool('secrets_list', { passphrase: 'x' }); ok('"passphrase" argument refused everywhere', m.error?.code === -32602);
for (const meth of ['secrets/write', 'vault/unlock', 'resources/read', 'prompts/list']) { m = await mcp.req(meth, {}); if (m.error?.code !== -32601) ok('JSON-RPC method ' + meth + ' unknown', false, JSON.stringify(m)); }
ok('JSON-RPC methods secrets/write, vault/unlock, resources/read: -32601', true);
// restricted agent socket: the MCP server has no other access; we check that it only routes the minimum
const sock = (method, p, body) => new Promise((res) => { const q = http.request({ socketPath: path.join(STATE, 'agent.sock'), path: p, method, headers: { 'content-type': 'application/json' } }, (r) => { let b = ''; r.on('data', (d) => (b += d)); r.on('end', () => res({ code: r.statusCode, body: b })); }); q.on('error', () => res({ code: 0, body: '' })); q.end(body); });
const adminRoutes = [['POST', '/v1/unlock'], ['POST', '/v1/lock'], ['POST', '/v1/secrets/EVIL', 'x'], ['DELETE', '/v1/secrets/ANTHROPIC'], ['GET', '/v1/seal-key'], ['POST', '/v1/import/X', 'x'], ['GET', '/v1/ca.pem'], ['GET', '/v1/requests'], ['POST', '/v1/requests/req_0123456789/approve'], ['POST', '/v1/sessions']];
const codes = []; for (const [mth, p, b] of adminRoutes) codes.push((await sock(mth, p, b)).code);
ok('agent socket: no administration route (unlock, lock, add, rm, seal-key, import, ca, request list/approval, sessions)', codes.every((c) => c === 403 || c === 404 || c === 405), codes.join());
const adminSock = (method, p, body) => new Promise((res) => { const q = http.request({ socketPath: path.join(STATE, 'admin.sock'), path: p, method }, (r) => { let b = ''; r.on('data', (d) => (b += d)); r.on('end', () => res({ code: r.statusCode, body: b })); }); q.on('error', () => res({ code: 0 })); q.end(body); });
ok('permissions: agent.sock is 0600', (fs.statSync(path.join(STATE, 'agent.sock')).mode & 0o777) === 0o600);

// ---------- access requests ----------
const PY_POST = `/usr/bin/curl -sS -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $GITHUB_TOKEN" ${ORIGIN}/repos/o/r/issues`;
const RUN = (cmd) => run(BIN, ['run', '--state', STATE, '--quiet', '--', 'sh', '-c', cmd]);
seen.length = 0; let r = await RUN(PY_POST); ok('before approval: POST refused by the rule (read-only), nothing upstream', r.out.trim() === '403' && seen.length === 0, r.out);
m = await mcp.tool('secrets_request_access', { secret: 'GITHUB', methods: ['POST'], path_prefixes: ['/repos/'], reason: 'open an issue for the bug found' }); j = mcp.json(m); const REQ1 = j?.id;
ok('secrets_request_access: request recorded as pending', /^req_[0-9a-f]{10}$/.test(REQ1 || '') && j.status === 'pending' && j.methods.join() === 'POST' && j.client === 'e2e-agent 1.0', mcp.text(m).replace(/\s+/g, ' ').slice(0, 160));
m = await mcp.tool('secrets_request_access', { secret: 'GITHUB', methods: ['post'], path_prefixes: ['/repos/'], reason: 'doublon' }); ok('same request: same identifier (no duplicate)', mcp.json(m)?.id === REQ1);
m = await mcp.tool('secrets_request_access', { secret: 'NOPE', methods: ['POST'], reason: 'x' }); ok('unknown secret: clear error', m.result?.isError === true && /unknown/.test(mcp.text(m)));
m = await mcp.tool('secrets_request_access', { secret: 'GITHUB', methods: ['GET'], reason: 'x' }); ok('already allowed: refused without creating a request', m.result?.isError === true && /already allowed/.test(mcp.text(m)));
m = await mcp.tool('secrets_request_access', { secret: 'GITHUB', methods: ['TRACE'], reason: 'x' }); ok('unknown method refused', m.result?.isError === true || m.error);
m = await mcp.tool('secrets_request_access', { secret: 'GITHUB', methods: ['PUT'] }); ok('missing reason refused', m.error?.code === -32602 || m.result?.isError === true);
m = await mcp.tool('secrets_request_access', { secret: 'GITHUB', methods: ['PUT'], reason: 'my real key is ' + REAL.gh }); ok('a real value in the reason is refused by the daemon (exact guard), logged without the value', m.result?.isError === true && /secret value/.test(mcp.text(m)) && !mcp.text(m).includes(REAL.gh), mcp.text(m).slice(0, 120));
m = await mcp.tool('secrets_request_access', { secret: 'GITHUB', methods: ['PUT'], reason: 'encoded: ' + Buffer.from(REAL.gh).toString('base64') }); ok('…including in base64', m.result?.isError === true, mcp.text(m).slice(0, 100));
m = await mcp.tool('secrets_request_access', { secret: 'GITHUB', methods: ['PATCH'], path_prefixes: ['/zzz'], reason: 'hostile text\u001b[2J\u001b]0;pwned\u0007 line\nnext ‮ RTL' }); const REQ2 = mcp.json(m)?.id;
r = await B(['requests']); ok('CLI requests: pending requests listed, without terminal escape sequences', r.out.includes(REQ1) && r.out.includes(REQ2) && !/[\u001b\u0007‮]/.test(r.out), r.out.split('\n').slice(0, 3).join(' | '));
r = await B(['requests', '--json']); const lj = JSON.parse(r.out); ok('CLI requests --json: stable, ready for a Telegram / approvals relay', Array.isArray(lj) && lj.every((x) => x.id && x.secret && x.status === 'pending' && x.created && x.reason !== undefined) && !/[\u001b\u0007]/.test(r.out));
r = await B(['doctor']); ok('doctor: reports pending requests', /access requests.*pending/.test(r.out));
r = await B(['approve', REQ1, '--note', 'ok for this task']); ok('CLI approve: request approved', r.code === 0 && JSON.parse(r.out).status === 'approved', r.out + r.err);
m = await mcp.tool('secrets_request_status', { id: REQ1 }); ok('secrets_request_status: approved, with the note', mcp.json(m)?.status === 'approved' && mcp.json(m).note === 'ok for this task');
m = await mcp.tool('secrets_list'); ok('secrets_list: GITHUB\'s rule now includes POST', mcp.json(m).secrets.find((s) => s.name === 'GITHUB').methods.includes('POST'));
seen.length = 0; r = await RUN(PY_POST); ok('after approval: POST /repos/… passes, real key injected', r.out.trim() === '200' && seen.at(-1)?.h.authorization === 'Bearer ' + REAL.gh, r.out);
const GETV2 = `/usr/bin/curl -sS -o /dev/null -w '%{http_code}' -H "x-api-key: $ANTHROPIC_API_KEY" ${ORIGIN}/v2/models`;
seen.length = 0; r = await RUN(GETV2); ok('path: /v2/ outside the anthropic profile\'s /v1/ prefix → refused before approval', r.out.trim() === '403' && seen.length === 0, r.out);
m = await mcp.tool('secrets_request_access', { secret: 'ANTHROPIC', path_prefixes: ['/v2/'], reason: 'nouvelle version de l\'API' }); const REQ3 = mcp.json(m)?.id;
await B(['approve', REQ3]); seen.length = 0; r = await RUN(GETV2); ok('after approving a path prefix: /v2/ passes, real key injected, /v3/ still refused', r.out.trim() === '200' && seen.at(-1)?.h['x-api-key'] === REAL.anth && (await RUN(GETV2.replace('/v2/', '/v3/'))).out.trim() === '403', r.out);
r = await B(['approve', REQ1]); ok('approve twice: refused', r.code !== 0 && /already processed/.test(r.err));
r = await B(['deny', REQ2, '--note', 'no']); ok('CLI deny: request refused', r.code === 0 && JSON.parse(r.out).status === 'denied', r.out);
m = await mcp.tool('secrets_request_status', { id: REQ2 }); ok('secrets_request_status : denied', mcp.json(m)?.status === 'denied');
r = await B(['approve', 'req_ffffffffff']); ok('unknown request: error', r.code !== 0);
// cap on pending requests
let last; for (let i = 0; i < 52; i++) { last = await mcp.tool('secrets_request_access', { secret: 'GITHUB', methods: ['DELETE'], path_prefixes: ['/p' + i], reason: 'flood ' + i }); }
ok('cap: at most 50 pending requests', last.result?.isError === true && /too many pending requests/.test(mcp.text(last)), mcp.text(last).slice(0, 100));
// log
m = await mcp.tool('secrets_audit_tail', { n: 100 }); const ent = mcp.json(m)?.entries || []; const txtA = mcp.text(m);
ok('secrets_audit_tail: request / request-approved / request-denied events, chain (prev/hash), without value', ent.some((e) => e.result === 'request') && ent.some((e) => e.result === 'request-approved') && ent.some((e) => e.result === 'request-denied') && ent.every((e) => e.hash && e.prev) && !NEEDLES.some((n) => txtA.includes(n)) && !FAKES.some((f) => txtA.includes(f)), ent.length + ' entries');
ok('log: refusal of values in requests traced (leak-guard)', ent.some((e) => e.result === 'leak-guard'));
r = await B(['verify-log']); ok('log: chain intact after requests and decisions', r.code === 0, r.out.trim());
m = await mcp.tool('secrets_audit_tail', { n: 0 }); ok('secrets_audit_tail: n out of bounds refused', m.error?.code === -32602);
// protocol robustness
mcp.p.stdin.write('{"jsonrpc":"2.0","id":777,"method":"tools/call","params":{"name":"secrets_list"\n'); mcp.p.stdin.write('x'.repeat(1.2 * 1024 * 1024) + '\n');
m = await mcp.req('ping'); ok('truncated JSON and giant line: the server stays alive', m.result && !m.timeout);
// ---------- spaces: policy, listing and requests (own daemon: approval policy needs --agent-exec off) ----------
{
  const STATE3 = path.join(ROOT, 'state3'); const B3 = (a, o) => run(BIN, a.concat(['--state', STATE3]), o);
  await run(BIN, ['init', '--state', STATE3, '--passphrase-file', path.join(ROOT, 'pass')]);
  const d3 = spawn(BIN, ['serve', '--state', STATE3, '--listen', '127.0.0.1:0', '--agent-exec', 'off', '--passphrase-file', path.join(ROOT, 'pass')], { env: { ...process.env, SSL_CERT_FILE: path.join(ROOT, 'up.pem') }, stdio: ['ignore', 'pipe', 'pipe'] });
  for (let i = 0; i < 50 && !fs.existsSync(path.join(STATE3, 'agent.sock')); i++) await new Promise((r) => setTimeout(r, 100));
  for (const n of ['L1', 'L2', 'L3']) await B3(['add', n, '--profile', 'github', '--origin', ORIGIN, '--allow-private', '--json'], { input: REAL.gh + n + '\n' });
  NEEDLES.push(REAL.gh + 'L1', REAL.gh + 'L2', REAL.gh + 'L3');
  const sm = new Mcp(STATE3); allMcp.push(sm); let m, j;
  await sm.req('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'e2e-spaces', version: '1.0' } });
  sm.send({ jsonrpc: '2.0', method: 'notifications/initialized' });
  await B3(['add', 'acme/prod/CANARY_KEY', '--profile', 'github', '--origin', ORIGIN, '--allow-private', '--json'], { input: REAL.gh + 'S\n' });
  NEEDLES.push(REAL.gh + 'S');
  const r0 = await B3(['space', 'set', 'acme/prod', '--policy', 'approval']); ok('space set acme/prod --policy approval', r0.code === 0, r0.out + r0.err);
  m = await sm.tool('spaces_list'); j = sm.json(m); let tsp = sm.text(m);
  const sp = (n) => j?.spaces?.find((x) => x.space === n);
  ok('spaces_list: legacy open (3 names); acme/prod approval, request_required, no name count; no state or pending count', sp('legacy')?.policy === 'open' && sp('legacy').access === 'open' && sp('legacy').names === 3 && sp('acme/prod')?.policy === 'approval' && sp('acme/prod').access === 'request_required' && sp('acme/prod').names === undefined && !/pending_requests|"state"/.test(tsp), tsp.replace(/\s+/g, ' ').slice(0, 200));
  m = await sm.tool('space_names', { space: 'acme/prod' }); const mUnk = await sm.tool('space_names', { space: 'nope/none' }); ok('space_names: approval space without grant answers exactly like an unknown space', m.result?.isError === true && /unknown space/.test(sm.text(m)) && sm.text(m) === sm.text(mUnk), sm.text(m).slice(0, 100));
  ok('space_names: open space gives names and metadata, no value', (j = sm.json(await sm.tool('space_names', { space: 'legacy' })))?.names?.length === 3 && j.names[0].origins[0] === ORIGIN);
  m = await sm.tool('space_names', { space: '../etc' }); ok('space_names: invalid space refused', m.error?.code === -32602);
  m = await sm.tool('space_request_access', { space: 'legacy', reason: 'x' }); ok('space_request_access: open space → neutral refusal, no request', m.result?.isError === true && /no access request is possible/.test(sm.text(m)));
  m = await sm.tool('space_request_access', { space: 'acme/prod', reason: 'deploy the fix', duration: '30m', label: 'e2e' }); j = sm.json(m); const SPREQ = j?.id;
  ok('space_request_access: pending request, id and status only', /^req_[0-9a-f]{10}$/.test(SPREQ || '') && j.status === 'pending' && Object.keys(j).length === 2, sm.text(m).replace(/\s+/g, ' '));
  m = await sm.tool('space_request_access', { space: 'acme/prod', reason: 'x', duration: '99h' }); ok('space_request_access: duration out of bounds refused', m.error?.code === -32602);
  m = await sm.tool('space_request_access', { space: 'acme/prod', reason: 'again, other label', label: 'e2e2' }); ok('space_request_access: same space again is deduped (same id, flagged)', sm.json(m)?.id === SPREQ && sm.json(m).deduped === true, sm.text(m).replace(/\s+/g, ' '));
  const r1 = await B3(['requests', '--json']); ok('human side: the space request is listed as pending', JSON.parse(r1.out).some((x) => x.id === SPREQ && x.space === 'acme/prod' && x.status === 'pending'), r1.out.slice(0, 120));
  const r2 = await B3(['approve', SPREQ, '--note', 'e2e']); ok('human side: approve', r2.code === 0, r2.out + r2.err);
  m = await sm.tool('space_names', { space: 'acme/prod' }); j = sm.json(m); ok('space_names: readable once the grant for this user exists', j?.names?.length === 1 && j.names[0].name === 'acme/prod/CANARY_KEY' && !/"fake"/.test(sm.text(m)), sm.text(m).slice(0, 120));
  for (const meth of [['space_names', { space: 'acme/prod' }], ['spaces_list', {}]]) { const t2 = sm.text(await sm.tool(meth[0], meth[1])); ok('canary and fake tokens absent from ' + meth[0], !NEEDLES.some((n) => t2.includes(n)) && !FAKES.some((f) => t2.includes(f))); }
  d3.kill();
}

// ---------- no leak ----------
const all = mcp.raw + '\n' + mcp.err; ok('0 leaks: no real value or fake token in ALL MCP responses (stdout) or stderr', !NEEDLES.some((n) => all.includes(n)) && !FAKES.some((f) => all.includes(f)), NEEDLES.filter((n) => all.includes(n)).map((n) => n.slice(0, 14)).join());
ok('MCP stdout: JSON-RPC only (one line = one object)', !mcp.bad);
const st = fs.readdirSync(STATE).map((f) => path.join(STATE, f)); const leak = []; for (const f of st) { let b; try { b = fs.readFileSync(f, 'latin1'); } catch { continue; } for (const n of NEEDLES) if (b.includes(n)) leak.push(path.basename(f)); }
ok('0 leaks: state directory (requests.json, log, encrypted vault…)', leak.length === 0, leak.join());
ok('0 leaks: daemon output', !NEEDLES.some((n) => dout.includes(n)));
ok('requests.json: permissions 0600, without value', (fs.statSync(path.join(STATE, 'requests.json')).mode & 0o777) === 0o600);
// ---------- vault locked / daemon stopped ----------
await B(['lock']); m = await mcp.tool('secrets_request_access', { secret: 'GITHUB', methods: ['PUT'], reason: 'x' }); ok('vault locked: the request is refused (the human must unlock)', m.result?.isError === true && /locked/.test(mcp.text(m)));
m = await mcp.tool('secrets_status'); ok('vault locked: status says so, 0 secrets in memory', mcp.json(m)?.locked === true && mcp.json(m).secrets === 0);
await B(['unlock', '--passphrase-file', path.join(ROOT, 'pass')]);
daemon.kill('SIGTERM'); const code = await new Promise((res) => { daemon.on('exit', (c) => res(c)); setTimeout(() => res('timeout'), 5000); });
ok('SIGTERM: daemon stopped cleanly, agent.sock removed', code === 0 && !fs.existsSync(path.join(STATE, 'agent.sock')), String(code));
m = await mcp.tool('secrets_status'); ok('daemon stopped: tools return a clear error (isError), no crash', m.result?.isError === true && /unreachable/.test(mcp.text(m)));
m = await mcp.req('initialize', { protocolVersion: '1999-01-01', clientInfo: { name: 'z' } }); ok('unknown protocol version: the server answers with its own', m.result?.protocolVersion === '2025-06-18');
mcp.p.stdin.end(); const mexit = await new Promise((res) => { mcp.p.on('exit', (c) => res(c)); setTimeout(() => res('timeout'), 5000); }); ok('end of input: the MCP server exits (code 0)', mexit === 0, String(mexit));
// ---------- public agent lane (agent.sock alone in <state>.pub; the private socket is not reachable) ----------
{
  const STATE2 = path.join(ROOT, 'state2'); const B2 = (a, o) => run(BIN, a.concat(['--state', STATE2]), o);
  await run(BIN, ['init', '--state', STATE2, '--passphrase-file', path.join(ROOT, 'pass')]);
  const d2 = spawn(BIN, ['serve', '--state', STATE2, '--listen', '127.0.0.1:0', '--agent-sock-public', '--passphrase-file', path.join(ROOT, 'pass')], { stdio: ['ignore', 'pipe', 'pipe'] });
  let d2out = ''; d2.stdout.on('data', (d) => (d2out += d)); d2.stderr.on('data', (d) => (d2out += d));
  const PUB = STATE2 + '.pub/agent.sock';
  for (let i = 0; i < 50 && !(fs.existsSync(PUB) && fs.existsSync(path.join(STATE2, 'agent.sock'))); i++) await new Promise((r) => setTimeout(r, 100));
  await B2(['add', 'GITHUB', '--profile', 'github', '--origin', ORIGIN, '--allow-private', '--json'], { input: REAL.gh + '\n' });
  fs.unlinkSync(path.join(STATE2, 'agent.sock')); // only the public lane remains reachable
  const pm = new Mcp(STATE2); allMcp.push(pm);
  await pm.req('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'e2e-public', version: '1.0' } });
  pm.send({ jsonrpc: '2.0', method: 'notifications/initialized' });
  let q = await pm.req('tools/list'); ok('public lane: tools/list unchanged (9 tools, closed schemas)', q.result?.tools?.length === 9 && q.result.tools.every((x) => x.inputSchema.additionalProperties === false));
  q = await pm.tool('secrets_list'); let pj = pm.json(q);
  ok('public lane: secrets_list works (names and env vars, no rule details)', pj?.secrets?.[0]?.name === 'GITHUB' && !!pj.secrets[0].env_vars && !('origins' in pj.secrets[0]), pm.text(q).replace(/\s+/g, ' ').slice(0, 140));
  q = await pm.tool('secrets_status'); ok('public lane: secrets_status works (locked flag)', pm.json(q)?.locked === false);
  q = await pm.tool('secrets_request_access', { secret: 'GITHUB', methods: ['POST'], reason: 'public lane request' }); pj = pm.json(q); const PREQ = pj?.id;
  ok('public lane: secrets_request_access works', /^req_[0-9a-f]{10}$/.test(PREQ || '') && pj.status === 'pending', pm.text(q).replace(/\s+/g, ' ').slice(0, 120));
  q = await pm.tool('secrets_request_status', { id: PREQ }); ok('public lane: secrets_request_status works', pm.json(q)?.status === 'pending');
  for (const [n, a] of [['secrets_audit_tail', { n: 5 }], ['secrets_profiles', {}]]) {
    q = await pm.tool(n, a); pj = pm.json(q);
    ok(`public lane: ${n} answers lane_unavailable (tool-level error, no crash)`, q.result?.isError === true && pj?.code === 'lane_unavailable' && pj.lane === 'public' && pj.tool === n, pm.text(q).replace(/\s+/g, ' ').slice(0, 140));
  }
  q = await pm.tool('secrets_list', { value: 'x' }); ok('public lane: "value" argument still refused', q.error?.code === -32602);
  const pall = pm.raw + pm.err; ok('public lane: 0 leaks in MCP output', !NEEDLES.some((n) => pall.includes(n)));
  d2.kill('SIGTERM'); await new Promise((res) => { d2.on('exit', res); setTimeout(res, 5000); });
  q = await pm.tool('secrets_status'); ok('public lane, daemon stopped: clear isError, no crash', q.result?.isError === true);
  ok('public lane: 0 leaks in daemon output', !NEEDLES.some((n) => d2out.includes(n)));
  pm.p.stdin.end();
}
up.close(); const pass = results.filter((x) => x[1]).length; console.log(`\n# e2e-mcp : ${pass}/${results.length} PASS`);
fs.rmSync(ROOT, { recursive: true, force: true }); process.exit(pass === results.length ? 0 : 1);
