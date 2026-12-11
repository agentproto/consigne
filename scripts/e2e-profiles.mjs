#!/usr/bin/env node
// Profils fournisseurs + re-signature AWS SigV4 (vrai `aws` CLI) et OVH « $1$ », contre des serveurs factices locaux
// qui vérifient la signature avec les VRAIES clés (implémentation indépendante, en JS). Valeurs factices TEST_CANARY_* uniquement.
// usage : node e2e-profiles.mjs BINAIRE [chemin de aws]
import net from 'node:net'; import https from 'node:https'; import fs from 'node:fs'; import path from 'node:path'; import crypto from 'node:crypto';
import { execFileSync, spawn } from 'node:child_process';
const BIN = process.argv[2]; const AWSCLI = process.argv[3] || '/opt/homebrew/bin/aws';
const ROOT = fs.mkdtempSync(path.join(process.env.TMPDIR || '/tmp', 'e2e5-')); const STATE = path.join(ROOT, 'state'); fs.mkdirSync(path.join(ROOT, 'home'));
const rnd = (n) => crypto.randomBytes(n).toString('hex'); const UP = (n) => [...crypto.randomBytes(n)].map((b) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'[b % 32]).join('');
const REAL = {
  anthropic: 'sk-ant-api03-TEST_CANARY_SECRET_' + rnd(12), openai: 'sk-proj-TEST_CANARY_SECRET_' + rnd(12), github: 'ghp_TEST_CANARY_SECRET_' + rnd(12),
  qonto: 'TEST_CANARY_SECRET_qonto_' + rnd(10), stripe: 'sk_test_TEST_CANARY_SECRET_' + rnd(12), fireworks: 'fw_TEST_CANARY_SECRET_' + rnd(12),
  awsAK: 'AKIA' + UP(16), awsSK: 'TEST_CANARY_SECRET_aws_' + rnd(8) + '/+' + rnd(2), awsTok: 'TEST_CANARY_SECRET_session_' + rnd(40),
  ovhAK: 'TEST' + rnd(6), ovhAS: 'TEST_CANARY_SECRET_ovh_as_' + rnd(8), ovhCK: 'TEST_CANARY_SECRET_ovh_ck_' + rnd(8),
};
const NEEDLES = Object.values(REAL);
const results = []; const ok = (n, c, d = '') => { results.push([n, !!c]); console.log(`${c ? 'PASS' : 'FAIL'} ${n}${d ? ' — ' + String(d).replace(/\n/g, ' ⏎ ').slice(0, 200) : ''}`); };
const sh = (a) => execFileSync('openssl', a, { cwd: ROOT, stdio: 'pipe' });
sh(['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', 'up.key', '-out', 'up.pem', '-days', '1', '-subj', '/CN=up', '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign', '-addext', 'subjectKeyIdentifier=hash']);
fs.writeFileSync(path.join(ROOT, 'l.ext'), 'subjectAltName=DNS:localhost\nauthorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n');
sh(['req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', 'l.key', '-out', 'l.csr', '-subj', '/CN=localhost']);
sh(['x509', '-req', '-in', 'l.csr', '-CA', 'up.pem', '-CAkey', 'up.key', '-CAcreateserial', '-out', 'l.pem', '-days', '1', '-extfile', 'l.ext']);

// ---------- vérificateur SigV4 indépendant (spécification AWS, écrit séparément du cœur Go) ----------
const hmac = (k, d) => crypto.createHmac('sha256', k).update(d).digest(); const sha = (d) => crypto.createHash('sha256').update(d).digest('hex');
const enc = (s) => [...Buffer.from(s)].map((c) => (/[A-Za-z0-9\-_.~]/.test(String.fromCharCode(c)) ? String.fromCharCode(c) : '%' + c.toString(16).toUpperCase().padStart(2, '0'))).join('');
function verifyAws(req, body, creds) {
  const m = /^AWS4-HMAC-SHA256 Credential=([^/]+)\/(\d{8})\/([^/]+)\/([^/]+)\/aws4_request, SignedHeaders=([^,]+), Signature=([0-9a-f]{64})$/.exec(req.headers.authorization || '');
  if (!m) return { ok: false, why: 'Authorization illisible' };
  const [, akid, date, region, service, signed, sig] = m;
  if (akid !== creds.ak) return { ok: false, why: 'AKID incorrect : ' + akid.slice(0, 8) };
  const [p, qs = ''] = req.url.split('?');
  const segs = []; for (const s of p.split('/')) { if (s === '' || s === '.') continue; if (s === '..') segs.pop(); else segs.push(s); }
  let cp = '/' + segs.join('/'); if (p.endsWith('/') && cp !== '/') cp += '/';
  const uri = service === 's3' ? p : [...cp].map((c) => (c === '/' ? '/' : enc(c))).join('').replace(/%25/g, (x) => x); // double encodage : on encode la chaîne déjà encodée
  const dbl = service === 's3' ? p : cp.split('/').map((s) => enc(s)).join('/');
  const query = qs.split('&').filter(Boolean).map((kv) => { const [k, v = ''] = kv.split('='); return [enc(decodeURIComponent(k)), enc(decodeURIComponent(v))]; }).sort((a, b) => (a[0] === b[0] ? (a[1] < b[1] ? -1 : 1) : a[0] < b[0] ? -1 : 1)).map(([k, v]) => k + '=' + v).join('&');
  const hdrs = signed.split(';').map((n) => n + ':' + String(req.headers[n] ?? '').trim().replace(/\s+/g, ' ') + '\n').join('');
  const xh = req.headers['x-amz-content-sha256']; const payload = xh && !/^[0-9a-f]{64}$/.test(xh) ? xh : sha(body);
  if (xh && /^[0-9a-f]{64}$/.test(xh) && xh !== sha(body)) return { ok: false, why: 'x-amz-content-sha256 ≠ corps' };
  const cr = [req.method, dbl, query, hdrs, signed, payload].join('\n');
  const scope = `${date}/${region}/${service}/aws4_request`; const sts = ['AWS4-HMAC-SHA256', req.headers['x-amz-date'], scope, sha(cr)].join('\n');
  const key = hmac(hmac(hmac(hmac('AWS4' + creds.sk, date), region), service), 'aws4_request');
  const want = hmac(key, sts).toString('hex');
  if (creds.tok && req.headers['x-amz-security-token'] !== creds.tok) return { ok: false, why: 'jeton de session incorrect' };
  return { ok: want === sig, why: want === sig ? '' : 'signature différente', service, region };
}
// ---------- serveur amont factice ----------
const seen = [];
const server = https.createServer({ key: fs.readFileSync(path.join(ROOT, 'l.key')), cert: fs.readFileSync(path.join(ROOT, 'l.pem')) }, (q, r) => {
  const chunks = []; q.on('data', (d) => chunks.push(d)); q.on('end', () => {
    const body = Buffer.concat(chunks); const rec = { method: q.method, url: q.url, h: q.headers, body: body.toString(), verdict: null };
    seen.push(rec);
    if ((q.headers.authorization || '').startsWith('AWS4-HMAC-SHA256')) {
      const v = verifyAws(q, body, { ak: REAL.awsAK, sk: REAL.awsSK, tok: server.useToken ? REAL.awsTok : null }); rec.verdict = v;
      if (!v.ok) { r.writeHead(403, { 'content-type': 'text/xml' }); return r.end(`<Error><Code>SignatureDoesNotMatch</Code><Message>${v.why}</Message></Error>`); }
      r.writeHead(200, { 'content-type': 'text/xml', 'x-amzn-requestid': 'rid-1' });
      if (v.service === 's3') return r.end(`<?xml version="1.0"?><ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Owner><ID>o</ID><DisplayName>${REAL.awsAK}</DisplayName></Owner><Buckets><Bucket><Name>bucket-test</Name><CreationDate>2020-01-01T00:00:00.000Z</CreationDate></Bucket></Buckets></ListAllMyBucketsResult>`);
      return r.end(`<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Arn>arn:aws:iam::123456789012:user/test</Arn><UserId>${REAL.awsAK}</UserId><Account>123456789012</Account></GetCallerIdentityResult><ResponseMetadata><RequestId>rid</RequestId></ResponseMetadata></GetCallerIdentityResponse>`);
    }
    if (q.headers['x-ovh-application'] !== undefined) {
      const url = `https://${q.headers.host}${q.url}`; const ts = q.headers['x-ovh-timestamp'];
      const want = '$1$' + crypto.createHash('sha1').update([REAL.ovhAS, REAL.ovhCK, q.method, url, body.toString(), ts].join('+')).digest('hex');
      rec.verdict = { ok: q.headers['x-ovh-signature'] === want && q.headers['x-ovh-application'] === REAL.ovhAK && q.headers['x-ovh-consumer'] === REAL.ovhCK, got: q.headers['x-ovh-signature'] };
      if (!rec.verdict.ok) { r.writeHead(403, { 'content-type': 'application/json' }); return r.end('{"message":"Invalid signature"}'); }
      r.writeHead(200, { 'content-type': 'application/json' }); return r.end(JSON.stringify({ nichandle: 'xx1234-ovh', app: q.headers['x-ovh-application'], consumer: q.headers['x-ovh-consumer'] }));
    }
    r.writeHead(200, { 'content-type': 'application/json' }); r.end(JSON.stringify({ ok: true, path: q.url, echo: { auth: q.headers.authorization || null, xapikey: q.headers['x-api-key'] || null } }));
  });
});
await new Promise((r) => server.listen(0, '127.0.0.1', r)); const PORT = server.address().port; const ORIGIN = `https://localhost:${PORT}`;
const run = (cmd, args, o = {}) => new Promise((res) => { let out = '', err = ''; const c = spawn(cmd, args, { cwd: ROOT, env: { ...process.env, ...(o.env || {}) }, stdio: ['pipe', 'pipe', 'pipe'] }); c.stdout.on('data', (d) => (out += d)); c.stderr.on('data', (d) => (err += d)); c.on('close', (code) => res({ code, out, err })); c.stdin.end(o.input ?? ''); setTimeout(() => c.kill('SIGKILL'), 60000); });
const agentOut = []; // tout ce que les agents ont vu
const B = (a, o) => run(BIN, a.concat(['--state', STATE]), o);
const RUN = async (shcmd, extra = [], env = {}) => { const r = await run(BIN, ['run', '--state', STATE, '--quiet', ...extra, '--', 'sh', '-c', shcmd], { env }); agentOut.push(r.out, r.err); return r; };
fs.writeFileSync(path.join(ROOT, 'pass'), 'phrase-de-passe-de-test-b5\n');
let r = await run(BIN, ['init', '--state', STATE, '--passphrase-file', path.join(ROOT, 'pass')]); ok('init', r.code === 0);
const daemon = spawn(BIN, ['serve', '--state', STATE, '--listen', '127.0.0.1:0', '--unknown', 'open', '--passphrase-file', path.join(ROOT, 'pass')], { env: { ...process.env, SSL_CERT_FILE: path.join(ROOT, 'up.pem') }, stdio: ['ignore', 'pipe', 'pipe'] });
let dout = ''; daemon.stdout.on('data', (d) => (dout += d)); daemon.stderr.on('data', (d) => (dout += d));
for (let i = 0; i < 50 && !fs.existsSync(path.join(STATE, 'serve.json')); i++) await new Promise((r) => setTimeout(r, 100));

// ---------- 1. catalogue ----------
r = await run(BIN, ['profiles', '--json']); const cat = JSON.parse(r.out); const by = Object.fromEntries(cat.map((p) => [p.name, p]));
ok('profiles : les 8 fournisseurs', ['anthropic', 'openai', 'github', 'qonto', 'stripe', 'fireworks', 'ovh', 'aws'].every((n) => by[n]) && cat.length === 8, cat.map((p) => p.name).join(','));
ok('profiles : origines et en-têtes exacts', by.anthropic.origins[0] === 'https://api.anthropic.com' && by.anthropic.locations[0].name === 'x-api-key' && by.openai.origins[0] === 'https://api.openai.com' && by.github.origins[0] === 'https://api.github.com' && by.qonto.origins[0] === 'https://thirdparty.qonto.com' && by.stripe.origins[0] === 'https://api.stripe.com' && by.fireworks.origins[0] === 'https://api.fireworks.ai' && by.ovh.origins[0] === 'https://eu.api.ovh.com' && by.aws.origins[0] === 'https://*.amazonaws.com');
ok('profiles : lecture seule par défaut (github, stripe, qonto GET /v2/, ovh, aws)', by.github.methods.join() === 'GET,HEAD' && by.stripe.methods.join() === 'GET,HEAD' && by.qonto.methods.join() === 'GET' && by.qonto.path_prefixes[0] === '/v2/' && by.ovh.methods.join() === 'GET' && by.aws.methods.join() === 'GET,HEAD');
r = await run(BIN, ['profiles']); ok('profiles : tableau lisible (hors JSON avec --json absent : JSON si pas un terminal)', r.code === 0 && r.out.length > 100);

// ---------- 2. fournisseurs à jeton simple (origine remplacée par le serveur factice) ----------
const simple = { anthropic: ['x-api-key', 'ANTHROPIC_API_KEY'], openai: ['authorization', 'OPENAI_API_KEY'], github: ['authorization', 'GITHUB_TOKEN'], stripe: ['authorization', 'STRIPE_API_KEY'], fireworks: ['authorization', 'FIREWORKS_API_KEY'], qonto: ['authorization', 'QONTO_API_KEY'] };
const fakes = {};
for (const [n, [hdr, env]] of Object.entries(simple)) {
  const extra = n === 'qonto' ? ['--user', 'mylogin-1234'] : [];
  r = await B(['add', n.toUpperCase(), '--profile', n, '--origin', ORIGIN, '--allow-private', ...extra, '--json'], { input: REAL[n] + '\n' });
  const j = r.code === 0 ? JSON.parse(r.out) : {}; fakes[n] = j.fake;
  const pfx = { anthropic: 'sk-ant-api03-', openai: 'sk-proj-', github: 'ghp_', stripe: 'sk_test_', fireworks: 'fw_' }[n];
  ok(`${n} : add --profile (faux jeton de même longueur${pfx ? ', préfixe ' + pfx : ''})`, r.code === 0 && j.fake && j.fake.length === REAL[n].length && (!pfx || j.fake.startsWith(pfx)) && /^[A-Za-z0-9_-]+$/.test(j.fake) && j.fake !== REAL[n], r.err.trim() || (j.fake || '').slice(0, 20));
}
const call = (n, method, p, extraH = '', body = '') => { const [hdr, env] = simple[n]; const val = n === 'openai' || n === 'github' || n === 'stripe' || n === 'fireworks' ? `Bearer $${env}` : n === 'qonto' ? `mylogin-1234:$${env}` : `$${env}`; const hn = hdr === 'x-api-key' ? 'x-api-key' : 'Authorization'; return `/usr/bin/curl -sS -X ${method} -o /dev/stderr -w '%{http_code}' ${body ? `-d '${body}' ` : ''}-H "${hn}: ${val}" ${extraH} ${ORIGIN}${p}`; };
const last = () => seen[seen.length - 1];
async function allowed(n, method, p, body = '') { seen.length = 0; const r = await RUN(call(n, method, p, '', body)); return { code: r.out.trim().slice(-3), r, up: last() }; }
async function denied(n, method, p) { seen.length = 0; const r = await RUN(call(n, method, p)); return { code: r.out.trim().slice(-3), seenN: seen.length }; }
const realIn = (rec, n) => { const [hdr] = simple[n]; const v = rec?.h[hdr]; return n === 'qonto' ? v === 'mylogin-1234:' + REAL[n] : hdr === 'x-api-key' ? v === REAL[n] : v === 'Bearer ' + REAL[n]; };
let a;
a = await allowed('anthropic', 'POST', '/v1/messages', '{"model":"x"}'); ok('anthropic : POST /v1/messages passe, vraie clé dans x-api-key', a.code === '200' && realIn(a.up, 'anthropic') && a.up.body === '{"model":"x"}', a.code);
ok('anthropic : le faux jeton n\'est pas la clé reçue', a.up && a.up.h['x-api-key'] !== fakes.anthropic);
a = await denied('anthropic', 'DELETE', '/v1/messages/x'); ok('anthropic : DELETE refusé (403), rien en amont', a.code === '403' && a.seenN === 0, a.code);
a = await denied('anthropic', 'GET', '/admin/x'); ok('anthropic : chemin hors /v1/ refusé', a.code === '403' && a.seenN === 0, a.code);
seen.length = 0; r = await RUN(`/usr/bin/curl -sS -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $ANTHROPIC_API_KEY" ${ORIGIN}/v1/models`); ok('anthropic : faux jeton dans un autre en-tête (Authorization) refusé', r.out.trim() === '403' && seen.length === 0, r.out);
a = await allowed('openai', 'POST', '/v1/chat/completions', '{}'); ok('openai : POST /v1/chat/completions, Bearer réel', a.code === '200' && realIn(a.up, 'openai'), a.code);
a = await denied('openai', 'PUT', '/v1/files/x'); ok('openai : PUT refusé', a.code === '403' && a.seenN === 0);
a = await allowed('github', 'GET', '/repos/o/r'); ok('github : GET passe, Bearer réel', a.code === '200' && realIn(a.up, 'github'), a.code);
a = await denied('github', 'POST', '/repos/o/r/issues'); ok('github : POST refusé (lecture seule)', a.code === '403' && a.seenN === 0, a.code);
a = await allowed('stripe', 'GET', '/v1/customers'); ok('stripe : GET passe, Bearer réel', a.code === '200' && realIn(a.up, 'stripe'), a.code);
a = await denied('stripe', 'POST', '/v1/charges'); ok('stripe : POST refusé (lecture seule)', a.code === '403' && a.seenN === 0, a.code);
a = await allowed('fireworks', 'POST', '/inference/v1/chat/completions', '{}'); ok('fireworks : POST /inference/v1/… Bearer réel', a.code === '200' && realIn(a.up, 'fireworks'), a.code);
a = await denied('fireworks', 'GET', '/other/x'); ok('fireworks : chemin hors profil refusé', a.code === '403' && a.seenN === 0);
a = await allowed('qonto', 'GET', '/v2/organization'); ok('qonto : GET /v2/ passe, « login:clé » réel', a.code === '200' && realIn(a.up, 'qonto'), a.up && a.up.h.authorization);
a = await denied('qonto', 'POST', '/v2/transfers'); ok('qonto : POST refusé (GET seulement)', a.code === '403' && a.seenN === 0, a.code);
a = await denied('qonto', 'GET', '/v1/x'); ok('qonto : hors /v2/ refusé', a.code === '403' && a.seenN === 0, a.code);
seen.length = 0; r = await RUN(`/usr/bin/curl -sS -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $QONTO_API_KEY" ${ORIGIN}/v2/organization`); ok('qonto : mauvaise forme (Bearer) refusée', r.out.trim() === '403' && seen.length === 0, r.out);
seen.length = 0; r = await RUN(`/usr/bin/curl -sS -o /dev/null -w '%{http_code}' -H "Authorization: otherlogin:$QONTO_API_KEY" ${ORIGIN}/v2/organization`); ok('qonto : login imposé par --user (autre login refusé)', r.out.trim() === '403' && seen.length === 0, r.out);
// ---------- 3. AWS SigV4 avec le vrai aws CLI ----------
r = await B(['add', 'AWSK', '--profile', 'aws', '--origin', ORIGIN, '--allow-private', '--json'], { input: `${REAL.awsAK}\n${REAL.awsSK}\n` }); const aj = JSON.parse(r.out || '{}');
ok('aws : add --profile (2 parties : faux AKIA… de 20 car., fausse clé de même longueur)', r.code === 0 && aj.parts?.length === 2 && aj.parts[0].fake.startsWith('AKIA') && aj.parts[0].fake.length === 20 && aj.parts[1].fake.length === REAL.awsSK.length && aj.parts[1].fake !== REAL.awsSK, r.err);
const AWSENV = { HOME: path.join(ROOT, 'home'), AWS_CONFIG_FILE: '/dev/null', AWS_SHARED_CREDENTIALS_FILE: '/dev/null', AWS_EC2_METADATA_DISABLED: 'true', AWS_DEFAULT_REGION: 'eu-west-3', AWS_PAGER: '', AWS_RETRY_MODE: 'standard', AWS_MAX_ATTEMPTS: '1' };
const awsc = (args) => `${AWSCLI} --no-cli-pager --endpoint-url ${ORIGIN} ${args}`;
// Témoins : le vérificateur indépendant est validé contre le vrai CLI (sans courtier), et rejette les fausses clés
const DIRECT = (ak, sk) => run('sh', ['-c', awsc('s3api list-buckets --output json')], { env: { ...AWSENV, AWS_CA_BUNDLE: path.join(ROOT, 'up.pem'), AWS_ACCESS_KEY_ID: ak, AWS_SECRET_ACCESS_KEY: sk, HTTPS_PROXY: '', https_proxy: '' } });
seen.length = 0; r = await DIRECT(REAL.awsAK, REAL.awsSK); ok('témoin AWS : le vrai CLI avec les vraies clés (sans courtier) est accepté par le vérificateur indépendant', r.code === 0 && seen.at(-1)?.verdict?.ok === true, r.err.trim().slice(0, 100));
seen.length = 0; r = await DIRECT(REAL.awsAK, 'TEST_FAKE_secret_' + rnd(12)); ok('témoin AWS : vraie clé d\'accès + FAUSSE clé secrète → signature rejetée (ce que le courtier corrige)', r.code !== 0 && seen.at(-1)?.verdict?.ok === false && seen.at(-1).verdict.why === 'signature différente', seen.at(-1)?.verdict?.why);
seen.length = 0; r = await RUN(awsc('s3api list-buckets --output json'), [], AWSENV);
const aws1 = seen.filter((x) => x.verdict); const lb = JSON.parse(r.out || '{}'); // le CLI réel a signé avec de FAUSSES clés
ok('aws CLI réel : s3api list-buckets réussit (signature re-vérifiée avec la vraie clé par le serveur)', r.code === 0 && lb.Buckets?.[0]?.Name === 'bucket-test' && aws1.length === 1 && aws1[0].verdict.ok, r.err.trim().slice(0, 150) + ' ' + JSON.stringify(aws1[0]?.verdict));
ok('aws : l\'amont a reçu la VRAIE clé d\'accès (et jamais la fausse)', aws1[0] && /Credential=([^/]+)\//.exec(aws1[0].h.authorization)?.[1] === REAL.awsAK && !aws1[0].h.authorization.includes(aj.parts[0].fake), aws1[0]?.h.authorization.slice(0, 80));
ok('aws : l\'agent n\'a vu ni la vraie clé d\'accès ni la clé secrète dans la réponse (masquée)', !r.out.includes(REAL.awsAK) && !r.out.includes(REAL.awsSK) && r.out.includes('REDACTED'), r.out.slice(0, 60));
seen.length = 0; r = await RUN(awsc('sts get-caller-identity --output json'), [], AWSENV);
ok('aws : lecture seule par défaut — POST (sts) refusé, rien en amont', r.code !== 0 && seen.length === 0, r.err.trim().slice(0, 120));
r = await B(['add', 'AWSK', '--profile', 'aws', '--origin', ORIGIN, '--allow-private', '--method', 'GET', '--method', 'POST', '--json'], { input: `${REAL.awsAK}\n${REAL.awsSK}\n` });
seen.length = 0; r = await RUN(awsc('sts get-caller-identity --output json'), [], AWSENV); const s1 = seen.filter((x) => x.verdict);
ok('aws CLI réel : sts get-caller-identity (POST, corps signé) avec --method POST', r.code === 0 && s1[0]?.verdict.ok && s1[0].method === 'POST' && s1[0].verdict.service === 'sts', r.err.trim().slice(0, 150) + JSON.stringify(s1[0]?.verdict));
ok('aws : la réponse (UserId = vraie clé d\'accès) est masquée pour l\'agent', !r.out.includes(REAL.awsAK), r.out.slice(0, 120));
// jeton de session
server.useToken = true; seen.length = 0;
r = await RUN(awsc('s3api list-buckets --output json'), [], AWSENV); ok('aws : sans jeton de session alors que le serveur en exige un → refus 403 du serveur (preuve que le vérificateur est strict)', r.code !== 0 && seen.at(-1)?.verdict?.ok === false, seen.at(-1)?.verdict?.why);
r = await B(['add', 'AWSK', '--profile', 'aws', '--origin', ORIGIN, '--allow-private', '--json'], { input: `${REAL.awsAK}\n${REAL.awsSK}\n${REAL.awsTok}\n` }); const tj = JSON.parse(r.out || '{}');
seen.length = 0; r = await RUN(awsc('s3api list-buckets --output json') + ' >/dev/null; echo "tok=$AWS_SESSION_TOKEN" >&2', [], AWSENV); const t1 = seen.filter((x) => x.verdict);
ok('aws CLI réel : jeton de session (3 parties) re-signé : signature et x-amz-security-token réels acceptés', tj.parts?.length === 3 && t1[0]?.verdict.ok && t1[0].h['x-amz-security-token'] === REAL.awsTok, r.err.trim().slice(0, 150) + JSON.stringify(t1[0]?.verdict));
ok('aws : l\'agent reçoit un FAUX jeton de session (même longueur), pas le vrai', r.err.includes('tok=') && !r.err.includes(REAL.awsTok) && tj.parts?.[2]?.fake?.length === REAL.awsTok.length, '');
server.useToken = false;
// ---------- 4. OVH $1$ ----------
r = await B(['add', 'OVHK', '--profile', 'ovh', '--origin', ORIGIN, '--allow-private', '--json'], { input: `${REAL.ovhAK}\n${REAL.ovhAS}\n${REAL.ovhCK}\n` }); const oj = JSON.parse(r.out || '{}');
ok('ovh : add --profile (3 parties : faux AK/AS/CK, variables OVH_*)', r.code === 0 && oj.parts?.length === 3 && oj.parts.map((p) => p.env_var).join() === 'OVH_APPLICATION_KEY,OVH_APPLICATION_SECRET,OVH_CONSUMER_KEY' && oj.parts[1].fake.length === REAL.ovhAS.length, r.err);
// client « python-ovh » (mêmes calculs que la bibliothèque) : il signe avec les FAUX AS/CK ; le courtier recalcule
const PYOVH = `import os,sys,time,json,hashlib,urllib.request
ak,as_,ck=os.environ['OVH_APPLICATION_KEY'],os.environ['OVH_APPLICATION_SECRET'],os.environ['OVH_CONSUMER_KEY']
method,url,body=sys.argv[1],sys.argv[2],(sys.argv[3] if len(sys.argv)>3 else '')
ts=str(int(time.time()));sig='$1$'+hashlib.sha1('+'.join([as_,ck,method,url,body,ts]).encode()).hexdigest()
req=urllib.request.Request(url,data=body.encode() if body else None,method=method,headers={'X-Ovh-Application':ak,'X-Ovh-Consumer':ck,'X-Ovh-Timestamp':ts,'X-Ovh-Signature':sig,'Content-type':'application/json'})
try:
  r=urllib.request.urlopen(req);print(r.status,r.read().decode())
except urllib.error.HTTPError as e: print(e.code,e.read().decode())`;
fs.writeFileSync(path.join(ROOT, 'pyovh.py'), PYOVH);
seen.length = 0; r = await run('python3', ['-I', path.join(ROOT, 'pyovh.py'), 'GET', `${ORIGIN}/1.0/me`], { env: { OVH_APPLICATION_KEY: REAL.ovhAK, OVH_APPLICATION_SECRET: REAL.ovhAS, OVH_CONSUMER_KEY: REAL.ovhCK, SSL_CERT_FILE: path.join(ROOT, 'up.pem'), HTTPS_PROXY: '', https_proxy: '' } });
ok('témoin OVH : le client avec les vraies clés (sans courtier) est accepté par le vérificateur', r.out.startsWith('200') && seen.at(-1)?.verdict?.ok === true, r.out.slice(0, 60));
seen.length = 0; r = await run('python3', ['-I', path.join(ROOT, 'pyovh.py'), 'GET', `${ORIGIN}/1.0/me`], { env: { OVH_APPLICATION_KEY: REAL.ovhAK, OVH_APPLICATION_SECRET: 'TEST_FAKE_as_' + rnd(10), OVH_CONSUMER_KEY: REAL.ovhCK, SSL_CERT_FILE: path.join(ROOT, 'up.pem'), HTTPS_PROXY: '', https_proxy: '' } });
ok('témoin OVH : avec un FAUX secret d\'application, la signature est rejetée (ce que le courtier corrige)', r.out.startsWith('403') && seen.at(-1)?.verdict?.ok === false, r.out.slice(0, 60));
seen.length = 0; r = await RUN(`python3 -I ${path.join(ROOT, 'pyovh.py')} GET ${ORIGIN}/1.0/me`); const o1 = seen.filter((x) => x.verdict);
ok('ovh : GET /1.0/me — signature $1$ recalculée avec les vraies AS/CK, acceptée par le serveur', r.out.startsWith('200') && o1[0]?.verdict.ok, r.out.slice(0, 80) + ' ' + (r.err || '').slice(0, 100));
ok('ovh : X-Ovh-Application/Consumer réels à l\'amont, signature ≠ celle de l\'agent', o1[0]?.h['x-ovh-application'] === REAL.ovhAK && o1[0]?.h['x-ovh-consumer'] === REAL.ovhCK && /^\$1\$[0-9a-f]{40}$/.test(o1[0]?.h['x-ovh-signature']));
ok('ovh : la réponse (écho AK/CK réels) est masquée pour l\'agent', !r.out.includes(REAL.ovhAK) && !r.out.includes(REAL.ovhCK) && r.out.includes('REDACTED'), r.out.slice(0, 100));
seen.length = 0; r = await RUN(`python3 -I ${path.join(ROOT, 'pyovh.py')} POST ${ORIGIN}/1.0/me/x '{"a":1}'`); ok('ovh : POST refusé par défaut (GET seulement)', r.out.startsWith('403') && seen.length === 0, r.out.slice(0, 80));
r = await B(['add', 'OVHK', '--profile', 'ovh', '--origin', ORIGIN, '--allow-private', '--allow-write', '--json'], { input: `${REAL.ovhAK}\n${REAL.ovhAS}\n${REAL.ovhCK}\n` });
seen.length = 0; r = await RUN(`python3 -I ${path.join(ROOT, 'pyovh.py')} POST ${ORIGIN}/1.0/me/x '{"a":1,"é":"✓"}'`); const o2 = seen.filter((x) => x.verdict);
ok('ovh : POST avec --allow-write — le corps JSON est signé et accepté', r.out.startsWith('200') && o2[0]?.verdict.ok && o2[0].body === '{"a":1,"é":"✓"}', r.out.slice(0, 80));
seen.length = 0; r = await RUN(`python3 -I ${path.join(ROOT, 'pyovh.py')} GET ${ORIGIN}/other/x`); ok('ovh : chemin hors /1.0/ /v1/ /v2/ refusé', r.out.startsWith('403') && seen.length === 0, r.out.slice(0, 80));
seen.length = 0; r = await RUN(`/usr/bin/curl -sS -o /dev/null -w '%{http_code}' -H "X-Ovh-Application: $OVH_APPLICATION_KEY" -H "X-Ovh-Timestamp: 1" ${ORIGIN}/1.0/me`); ok('ovh : consumer manquant → refus (jamais de requête à moitié signée)', r.out.trim() === '403' && seen.length === 0, r.out);
seen.length = 0; r = await RUN(`/usr/bin/curl -sS -o /dev/null -w '%{http_code}' -H "X-Ovh-Application: $OVH_APPLICATION_KEY" -H "X-Ovh-Consumer: $OVH_CONSUMER_KEY" -H "X-Foo: $OVH_APPLICATION_SECRET" ${ORIGIN}/1.0/me`); ok('ovh : faux secret d\'application hors emplacement → refus', r.out.trim() === '403' && seen.length === 0, r.out);
// ---------- 5. migrate-env, list ----------
const envf = path.join(ROOT, 'test.env');
fs.writeFileSync(envf, `# config\nPORT=3000\nexport ANTHROPIC_API_KEY=${REAL.anthropic}\nOPENAI_API_KEY="${REAL.openai}"\nAWS_ACCESS_KEY_ID=${REAL.awsAK}\nAWS_SECRET_ACCESS_KEY=${REAL.awsSK}\nOVH_APPLICATION_KEY=${REAL.ovhAK}\nOVH_APPLICATION_SECRET=${REAL.ovhAS}\nOVH_CONSUMER_KEY=${REAL.ovhCK}\nDATABASE_URL=postgres://u:TEST_CANARY_SECRET_pw_${rnd(4)}@db.local/app\nNODE_ENV=production\n`);
const tpl = path.join(ROOT, 'test.env.template');
r = await run(BIN, ['migrate-env', envf, '--out', tpl, '--json']); const plan = JSON.parse(r.out);
ok('migrate-env : plan sans aucune valeur (ni sortie ni modèle)', !NEEDLES.some((n) => r.out.includes(n)) && !r.out.includes('TEST_CANARY_SECRET_pw_') && !fs.readFileSync(tpl, 'utf8').includes('TEST_CANARY'), '');
const tp = fs.readFileSync(tpl, 'utf8');
ok('migrate-env : modèle avec $$SECRET[NOM]$$ (simples et parties), configuration conservée', tp.includes('export ANTHROPIC_API_KEY=$$SECRET[ANTHROPIC]$$') && tp.includes('OPENAI_API_KEY=$$SECRET[OPENAI]$$') && tp.includes('AWS_SECRET_ACCESS_KEY=$$SECRET[AWS.secret_access_key]$$') && tp.includes('OVH_CONSUMER_KEY=$$SECRET[OVH.consumer_key]$$') && tp.includes('DATABASE_URL=$$SECRET[DATABASE_URL]$$') && tp.includes('PORT=3000') && tp.includes('NODE_ENV=production'), tp.split('\n').slice(0, 3).join(' | '));
ok('migrate-env : groupes reconnus (aws 2 parties, ovh 3 parties, URL à identifiants signalée)', plan.plan.filter((x) => x.profile === 'aws').length === 2 && plan.plan.filter((x) => x.profile === 'ovh').length === 3 && plan.plan.some((x) => x.variable === 'DATABASE_URL' && x.action === 'coffre' && !x.profile) && plan.plan.some((x) => x.variable === 'PORT' && x.action === 'garder'));
r = await run(BIN, ['migrate-env', envf, '--apply', '--json', '--state', STATE]); const ap = JSON.parse(r.out);
ok('migrate-env --apply : rangés dans le coffre (anthropic, openai, aws, ovh), sans profil ignoré', ap.applied.ANTHROPIC === 'rangé dans le coffre' && ap.applied.OPENAI === 'rangé dans le coffre' && ap.applied.AWS === 'rangé dans le coffre' && ap.applied.OVH === 'rangé dans le coffre' && String(ap.applied.DATABASE_URL).startsWith('ignoré') && !NEEDLES.some((n) => r.out.includes(n)), JSON.stringify(ap.applied));
r = await B(['list', '--json']); ok('list : profils, variables et signature visibles, aucune valeur', r.out.includes('"profile":"aws"') && r.out.includes('aws-sigv4') && !NEEDLES.some((n) => r.out.includes(n)));
r = await B(['unknown-cmd']); ok('add --profile inconnu : erreur claire', (await B(['add', 'X', '--profile', 'nope'], { input: 'x\n' })).err.includes('profil inconnu'));
// ---------- 6. non-fuite ----------
const files = fs.readdirSync(STATE).map((f) => path.join(STATE, f)); let leak = [];
for (const f of files) { let b; try { b = fs.readFileSync(f, 'latin1'); } catch { continue; } for (const n of NEEDLES) if (b.includes(n)) leak.push(path.basename(f) + ':' + n.slice(0, 12)); }
ok('non-fuite : aucune vraie valeur dans le dossier d\'état (coffre chiffré, journal, socket, AC, bundle)', leak.length === 0, leak.join(','));
const all = agentOut.join('\n'); ok('non-fuite : aucune vraie valeur dans ce que les agents ont vu (stdout/stderr des commandes)', !NEEDLES.some((n) => all.includes(n)), NEEDLES.filter((n) => all.includes(n)).map((n) => n.slice(0, 14)).join());
ok('non-fuite : aucune vraie valeur dans la sortie du démon', !NEEDLES.some((n) => dout.includes(n)));
const ps = execFileSync('ps', ['eww', '-ax'], { encoding: 'latin1', maxBuffer: 1 << 26 }); ok('non-fuite : arguments et environnements des processus (ps eww)', !NEEDLES.some((n) => ps.includes(n)));
const logtxt = fs.readFileSync(path.join(STATE, 'audit.log'), 'utf8'); ok('journal : sans valeur ni faux jeton', !NEEDLES.some((n) => logtxt.includes(n)) && !Object.values(fakes).some((f) => logtxt.includes(f)));
r = await B(['verify-log']); ok('journal : chaîne intacte', r.code === 0, r.out.trim());
daemon.kill('SIGTERM'); const code = await new Promise((res) => { daemon.on('exit', (c) => res(c)); setTimeout(() => res('timeout'), 5000); }); ok('SIGTERM : le démon quitte proprement', code === 0, String(code));
server.close(); const pass = results.filter((x) => x[1]).length; console.log(`\n# e2e-b5 : ${pass}/${results.length} PASS`);
fs.rmSync(ROOT, { recursive: true, force: true }); process.exit(pass === results.length ? 0 : 1);
