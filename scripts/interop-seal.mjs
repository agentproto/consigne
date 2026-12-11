#!/usr/bin/env node
// Interopérabilité vivante TS <-> Go : usage : node interop-seal.mjs BINAIRE BUNDLE_TS (esbuild de @agentproto/secrets/seal)
import { execFileSync } from 'node:child_process'; import fs from 'node:fs'; import os from 'node:os'; import path from 'node:path'; import crypto from 'node:crypto';
const [BIN, TS] = process.argv.slice(2); const ts = await import(TS);
const tmp = fs.mkdtempSync(path.join(process.env.TMPDIR || os.tmpdir(), 'interop-'));
let pass = 0, fail = 0; const ok = (n, c, d = '') => { c ? pass++ : fail++; console.log(`${c ? 'PASS' : 'FAIL'} ${n}${d ? ' — ' + d : ''}`); };
const go = (args, input) => execFileSync(BIN, args, { input, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'] });
const samples = ['TEST_CANARY_SECRET_x', 'a', 'accent é ✓ 🔑 multi\nligne', 'x'.repeat(4096), 'sk-' + crypto.randomBytes(24).toString('base64url')];
// 1. TS -> Go : paire Go, scellé TS, ouverture Go
const gkp = JSON.parse(go(['seal-keygen'])); const gkey = path.join(tmp, 'go.key'); fs.writeFileSync(gkey, gkp.privateKey, { mode: 0o600 });
for (const [i, s] of samples.entries()) { const env = await ts.seal(s, gkp.publicKey); let out; try { out = go(['unseal', '--key-file', gkey], env); } catch (e) { out = 'ERR ' + e.stderr; } ok(`TS -> Go #${i} (${Buffer.byteLength(s)} o)`, out === s); }
// 2. Go -> TS : paire TS, scellé Go (CLI), ouverture TS
const tkp = await ts.generateSealKeyPair();
for (const [i, s] of samples.entries()) { const env = go(['seal', '--to', tkp.publicKey], s).trim(); let out; try { out = await ts.unseal(env, tkp.privateKey); } catch (e) { out = 'ERR ' + e.message; } ok(`Go -> TS #${i} (${Buffer.byteLength(s)} o)`, out === s.replace(/\n+$/, '')); }
// 3. mêmes dérivations d'identifiants : keyId et clé publique
const pub = await ts.sealingPublicKey(tkp.privateKey); ok('TS : sealingPublicKey cohérent', pub === tkp.publicKey);
// 4. paire générée par Go lisible par TS (sealingPublicKey sur la clé privée Go)
ok('Go : la clé privée générée par Go donne la même clé publique côté TS', await ts.sealingPublicKey(gkp.privateKey) === gkp.publicKey);
// 5. altérations : refus des deux côtés
const e1 = await ts.seal('v', gkp.publicKey); const env = JSON.parse(Buffer.from(e1, 'base64').toString()); env.ct = Buffer.from(env.ct, 'base64').map((b, i) => i ? b : b ^ 1).toString('base64'); const bad = Buffer.from(JSON.stringify(env)).toString('base64');
let rej = false; try { go(['unseal', '--key-file', gkey], bad); } catch { rej = true; } ok('Go refuse une enveloppe TS altérée', rej);
const ge = go(['seal', '--to', tkp.publicKey], 'v').trim(); const ge2 = JSON.parse(Buffer.from(ge, 'base64').toString()); ge2.tag = Buffer.from(ge2.tag, 'base64').map((b, i) => i ? b : b ^ 1).toString('base64');
let rej2 = false; try { await ts.unseal(Buffer.from(JSON.stringify(ge2)).toString('base64'), tkp.privateKey); } catch { rej2 = true; } ok('TS refuse une enveloppe Go altérée', rej2);
// 6. format : champs identiques
ok('enveloppe Go : champs v/alg/epk/iv/ct/tag = ceux de TS', JSON.stringify(Object.keys(ge2)) === JSON.stringify(Object.keys(env)) && ge2.v === 1 && ge2.alg === ts.SEAL_ALG);
fs.rmSync(tmp, { recursive: true, force: true }); console.log(`# interop : ${pass}/${pass + fail} PASS`); process.exit(fail ? 1 : 0);
