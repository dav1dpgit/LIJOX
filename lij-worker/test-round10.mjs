// test-round10.mjs — lij-worker 0.26.0 (S76 Mon 2026-12-07, DP "Go on repairs as recommended (1, 3, 4 and 8)" · "go on
// the three rounds"; docs/design/public-keys/public-keys-repair-r1.md and -r2.md): A COPY'S NAME IS A HASH.
//   · "key" (the default): the entry named by the public key is the copy, as in 0.25.0; a twin named by sha256 of the
//     key is kept level; a copy forgotten at a 0.25.0 door loses its twin
//   · "both": the higher number of the two is the copy; both are written
//   · "hash": only the entry named by the hash is written; an entry named by a key is folded in and removed
//   · two doors on one store, one step apart (key beside both; both beside hash), never disagree about a copy
//   · the challenge asked for by the name in a body; /backup/exists; /backup/names
// Run: node test-round10.mjs   (CI runs it before the deploy; a red here blocks)
import * as secp from '@noble/secp256k1';
import { createHmac, createHash, randomBytes } from 'node:crypto';
import worker from './src/index.js';
import { recordAllows } from './src/mirror.js';

secp.etc.hmacSha256Sync = (key, ...msgs) => { const h = createHmac('sha256', Buffer.from(key)); for (const m of msgs) h.update(Buffer.from(m)); return new Uint8Array(h.digest()); };
let fails = 0;
const ok = (m) => console.log('  ok · ' + m);
const check = (c, m, extra) => { if (!c) { fails++; console.log('FAIL · ' + m + (extra !== undefined ? ' — ' + JSON.stringify(extra).slice(0, 500) : '')); } else ok(m); };
const hex = (b) => Buffer.from(b).toString('hex');
const sha = (b) => createHash('sha256').update(b).digest();

// a store with metadata (the clock), as KV and the box's file store have
const mkStore = () => new Map();
const kvOf = (store) => ({
  get: async (k) => (store.has(k) ? store.get(k).v : null),
  getWithMetadata: async (k) => (store.has(k) ? { value: store.get(k).v, metadata: store.get(k).meta || null } : { value: null, metadata: null }),
  put: async (k, v, o) => { store.set(k, { v, meta: (o && o.metadata) || null }); },
  delete: async (k) => { store.delete(k); },
  list: async (o) => ({ keys: [...store.keys()].filter((k) => !o || !o.prefix || k.startsWith(o.prefix)).sort().map((name) => ({ name })), list_complete: true }),
});
const door = (store, mode) => ({ LIJ_KV: kvOf(store), ...(mode ? { LIJ_BACKUP_NAMES: mode } : {}) });
const call = async (env, method, path, body) => {
  const r = await worker.fetch(new Request('https://lij-worker.test' + path, { method, headers: { 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined }), env, {});
  let j = null; try { j = await r.json(); } catch (e) {}
  return { status: r.status, json: j };
};
const be64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; };
const digestV1 = (action, nonce, pk) => sha(Buffer.concat([Buffer.from('lij-backup-v1'), Buffer.from(action), Buffer.from(nonce, 'hex'), Buffer.from(pk, 'hex')]));
const digestV2 = (action, nonce, pk, fp, version) => sha(Buffer.concat([Buffer.from('lij-backup-v2'), Buffer.from(action), Buffer.from(nonce, 'hex'), Buffer.from(pk, 'hex'), Buffer.from(fp, 'hex'), be64(version)]));
const fpOf = (blob) => hex(sha(Buffer.from(blob.encrypted_data)));
const wallet = () => { const priv = randomBytes(32), pubBytes = secp.getPublicKey(priv, true); return { priv, pub: hex(pubBytes), name: hex(sha(pubBytes)) }; };
const sign = (w, d) => hex(secp.sign(d, w.priv).toCompactRawBytes());
// the two ways a challenge is asked for: by the key in the address (engines before v404), by the name in a body
const chalOld = async (env, w) => (await call(env, 'GET', '/backup/challenge?pubkey=' + w.pub)).json.nonce;
const chalNew = async (env, w) => (await call(env, 'POST', '/backup/challenge', { id: w.name })).json.nonce;
const copy = (w, version, fill, label) => ({ pubkey_hex: label || w.pub, version, saved_at_ms: 1796000000000 + version, encrypted_data: Array.from({ length: 48 }, () => fill) });
const push = async (env, w, blob, chal) => { const nonce = await (chal || chalOld)(env, w); return call(env, 'POST', '/backup', { pubkey_hex: w.pub, nonce, auth_v: 2, signature: sign(w, digestV2('backup-push', nonce, w.pub, fpOf(blob), blob.version)), blob }); };
const read = async (env, w, path, chal) => { const nonce = await (chal || chalOld)(env, w); return call(env, 'POST', path, { pubkey_hex: w.pub, nonce, signature: sign(w, digestV1('backup-read', nonce, w.pub)) }); };
const forget = async (env, w, chal) => { const nonce = await (chal || chalOld)(env, w); return call(env, 'POST', '/backup/forget', { pubkey_hex: w.pub, nonce, signature: sign(w, digestV1('backup-forget', nonce, w.pub)) }); };
const rec = (store, k) => (store.has(k) ? JSON.parse(store.get(k).v) : null);
const setRaw = (store, k, obj) => store.set(k, { v: JSON.stringify(obj), meta: { c: Date.now() } });

// ── "key": as 0.25.0, with a twin ──────────────────────────────────────────────────────────────────────────────────
{
  const s = mkStore(), d = door(s), w = wallet();
  let r = await push(d, w, copy(w, 5, 1));
  const a = rec(s, 'backup:' + w.pub), b = rec(s, 'bk:' + w.name);
  check(r.status === 200 && a && b && a.version === 5 && b.version === 5 && a.pubkey_hex === w.pub && b.pubkey_hex === w.name && a.fingerprint === b.fingerprint, 'n1 key: a push writes the entry named by the key (its label the key) and the twin named by the hash (its label the name)', r);
  r = await read(d, w, '/backup/fetch');
  check(r.status === 200 && r.json.found === true && JSON.stringify(r.json.blob) === s.get('backup:' + w.pub).v, 'n1 key: the read answers the entry named by the key, byte for byte', r.status);

  const w2 = wallet();
  setRaw(s, 'backup:' + w2.pub, Object.assign(copy(w2, 7312, 2), { fingerprint: fpOf(copy(w2, 7312, 2)) }));
  r = await call(d, 'POST', '/backup/exists', { id: w2.name });
  check(r.status === 200 && r.json.found === false, 'n2 key: a copy stored before 0.26.0 has no twin until it is looked at', r);
  r = await read(d, w2, '/backup/meta');
  check(r.status === 200 && r.json.found === true && r.json.version === 7312 && rec(s, 'bk:' + w2.name).version === 7312 && rec(s, 'bk:' + w2.name).pubkey_hex === w2.name, 'n2 key: the first look gives it its twin', r);
  r = await call(d, 'POST', '/backup/exists', { id: w2.name });
  const r2 = await call(d, 'POST', '/backup/exists', { id: hex(randomBytes(32)) });
  check(r.json.found === true && r2.json.found === false && Object.keys(r.json).join() === 'found,moved,ready' && r.json.moved === false && r.json.ready === false, 'n2 /backup/exists: yes for the name, no for another, and nothing else in the answer (0.27.0: and whether the name points to another)', [r.json, r2.json]);
  r = await call(d, 'POST', '/backup/exists', { id: w2.pub });
  check(r.status === 400, 'n2 /backup/exists takes a name (64 hex), not a public key', r);

  s.delete('backup:' + w2.pub);   // what a 0.25.0 door's forget does: the entry named by the key only
  r = await read(d, w2, '/backup/meta');
  check(r.status === 200 && r.json.found === false && !s.has('bk:' + w2.name), 'n3 key: a copy forgotten at a 0.25.0 door is gone here too, and so is its twin', r);

  setRaw(s, 'backup:' + w.pub, copy(w, 2, 9));   // a 0.25.0 door: forgotten, then a lower number sent
  r = await read(d, w, '/backup/meta');
  check(r.json.found === true && r.json.version === 2 && rec(s, 'bk:' + w.name).version === 2, 'n4 key: the entry named by the key is the copy even when its number is lower; the twin follows', r);

  r = await forget(d, w);
  check(r.status === 200 && r.json.existed === true && !s.has('backup:' + w.pub) && !s.has('bk:' + w.name) && s.has('tomb:backup:' + w.pub), 'n4 key: a forget removes both and leaves the removal on record as before', r);
}

// ── the challenge by the name; the label ────────────────────────────────────────────────────────────────────────────
{
  const s = mkStore(), d = door(s), w = wallet();
  let r = await call(d, 'POST', '/backup/challenge', { id: w.name });
  check(r.status === 200 && /^[0-9a-f]{64}$/.test(r.json.nonce) && s.has('bkpchal:' + w.name + ':' + r.json.nonce) && ![...s.keys()].some((k) => k.includes(w.pub)), 'n5 a challenge asked for by the name: no public key in the address or in the store', r);
  r = await call(d, 'POST', '/backup/challenge', { id: w.pub });
  check(r.status === 400, 'n5 a challenge by POST takes a name only', r);
  s.clear();   // the unused challenge above would stand for its 120 s
  r = await push(d, w, copy(w, 3, 4, w.name), chalNew);
  check(r.status === 200 && rec(s, 'bk:' + w.name).version === 3 && ![...s.keys()].some((k) => k.startsWith('bkpchal:')), 'n5 a push on that challenge with the name as its label is taken; the challenge is used up', r);
  r = await read(d, w, '/backup/meta', chalNew);
  check(r.status === 200 && r.json.found === true && r.json.version === 3, 'n5 and read back on a challenge by the name', r);
  r = await push(d, w, copy(w, 4, 4, hex(randomBytes(32))), chalNew);
  check(r.status === 400 && /does not match/.test(r.json.error), 'n5 a label that is neither the key nor its name is refused', r);
  const other = wallet();
  const nonce = await chalNew(d, w);
  r = await call(d, 'POST', '/backup/meta', { pubkey_hex: other.pub, nonce, signature: sign(other, digestV1('backup-read', nonce, other.pub)) });
  check(r.status === 401, 'n5 a challenge for one name is no use to another key', r);
}

// ── "both" ─────────────────────────────────────────────────────────────────────────────────────────────────────────
{
  const s = mkStore(), d = door(s, 'both'), w = wallet();
  setRaw(s, 'backup:' + w.pub, copy(w, 5, 1));
  setRaw(s, 'bk:' + w.name, copy(w, 8, 2, w.name));   // a door on "hash" wrote number 8
  let r = await read(d, w, '/backup/meta');
  check(r.json.found === true && r.json.version === 8 && rec(s, 'backup:' + w.pub).version === 5, 'n6 both: the higher number is the copy (here the entry named by the hash); nothing is rewritten on a read', r);
  r = await push(d, w, copy(w, 7, 3));
  check(r.status === 409 && r.json.existing_version === 8, 'n6 both: a lower push is refused and names the higher copy', r);
  r = await push(d, w, copy(w, 9, 3));
  check(r.status === 200 && rec(s, 'backup:' + w.pub).version === 9 && rec(s, 'bk:' + w.name).version === 9, 'n6 both: a push writes both entries', r);
  setRaw(s, 'backup:' + w.pub, copy(w, 12, 4));   // a door on "key" wrote number 12
  r = await read(d, w, '/backup/fetch');
  check(r.json.found === true && r.json.blob.version === 12 && rec(s, 'bk:' + w.name).version === 12, 'n6 both: the entry named by the key is higher — it is the copy, and its twin is brought level', r.json && r.json.blob && r.json.blob.version);
  s.delete('backup:' + w.pub);
  r = await read(d, w, '/backup/meta');
  check(r.json.found === true && r.json.version === 12 && s.has('bk:' + w.name), 'n6 both: with the entry named by the key gone (a fold elsewhere) the copy is still found; nothing is dropped', r);
}

// ── "hash" ─────────────────────────────────────────────────────────────────────────────────────────────────────────
{
  const s = mkStore(), d = door(s, 'hash'), w = wallet();
  let r = await push(d, w, copy(w, 5, 1));
  check(r.status === 200 && !s.has('backup:' + w.pub) && rec(s, 'bk:' + w.name).version === 5 && rec(s, 'bk:' + w.name).pubkey_hex === w.name, 'n7 hash: a push (even in the old form) writes only the entry named by the hash', r);
  check(![...s.keys()].some((k) => k.startsWith('backup:') || k.startsWith('tomb:backup:')) && !s.get('bk:' + w.name).v.includes(w.pub), 'n7 hash: no entry, no removal record and no label carries the public key', [...s.keys()]);
  r = await read(d, w, '/backup/fetch');
  check(r.status === 200 && r.json.found === true && r.json.blob.version === 5, 'n7 hash: an engine before v404 still reads its copy', r.status);

  const w2 = wallet();
  setRaw(s, 'backup:' + w2.pub, Object.assign(copy(w2, 40, 2), { fingerprint: fpOf(copy(w2, 40, 2)), accepted: [{ v: 40, fp: fpOf(copy(w2, 40, 2)), at: 1 }] }));
  s.get('backup:' + w2.pub).meta = { c: 1000 };
  r = await read(d, w2, '/backup/meta');
  const tw = s.get('bk:' + w2.name), tomb = s.get('tomb:backup:' + w2.pub);
  check(r.json.found === true && r.json.version === 40 && r.json.accepted.length === 1 && !s.has('backup:' + w2.pub) && rec(s, 'bk:' + w2.name).pubkey_hex === w2.name, 'n7 hash: an entry named by a key is folded into the entry named by the hash and removed; its record of uploads is kept', r);
  check(tw && tomb && tw.meta && tomb.meta && tw.meta.c === tomb.meta.c, 'n7 hash: the folded entry and the removal carry one clock', [tw && tw.meta, tomb && tomb.meta]);
  setRaw(s, 'backup:' + w2.pub, copy(w2, 39, 3));   // a door on "both" wrote a LOWER number beside it
  r = await read(d, w2, '/backup/meta');
  check(r.json.version === 40 && !s.has('backup:' + w2.pub) && rec(s, 'bk:' + w2.name).version === 40, 'n7 hash: a lower entry named by the key is removed and the copy stands', r);

  const w3 = wallet();
  r = await forget(d, w3);
  check(r.status === 200 && r.json.existed === false && !s.has('tomb:backup:' + w3.pub), 'n11 hash: a forget of nothing leaves no record that carries a public key', [...s.keys()].filter((k) => k.includes(w3.pub)));
  r = await forget(d, w);
  check(r.json.existed === true && !s.has('bk:' + w.name), 'n11 hash: a forget removes the copy', r);
}

// ── two doors on one store, one step apart ─────────────────────────────────────────────────────────────────────────
{
  const s = mkStore(), K = door(s, 'key'), B = door(s, 'both'), w = wallet();
  let r = await push(B, w, copy(w, 10, 1));
  r = await read(K, w, '/backup/meta');
  check(r.json.found === true && r.json.version === 10, 'n8 key beside both: a push at "both" is the copy at "key"', r);
  await push(K, w, copy(w, 11, 2));
  r = await read(B, w, '/backup/meta');
  check(r.json.version === 11, 'n8 key beside both: a push at "key" is the copy at "both"', r);
  await forget(K, w);
  r = await read(B, w, '/backup/meta');
  const r0 = await call(B, 'POST', '/backup/exists', { id: w.name });
  check(r.json.found === false && r0.json.found === false, 'n8 key beside both: a forget at "key" is a forget at "both"', [r.json, r0.json]);
  await push(K, w, copy(w, 1, 3));
  await forget(B, w);
  r = await read(K, w, '/backup/meta');
  check(r.json.found === false, 'n8 key beside both: a forget at "both" is a forget at "key"', r);
}
{
  const s = mkStore(), B = door(s, 'both'), H = door(s, 'hash'), w = wallet();
  await push(B, w, copy(w, 20, 1));
  let r = await read(H, w, '/backup/meta');   // the fold
  check(r.json.version === 20 && !s.has('backup:' + w.pub), 'n9 both beside hash: "hash" folds what "both" wrote', r);
  r = await read(B, w, '/backup/meta');
  check(r.json.found === true && r.json.version === 20, 'n9 both beside hash: after the fold "both" still finds the copy', r);
  await push(H, w, copy(w, 21, 2));
  r = await read(B, w, '/backup/fetch');
  check(r.json.found === true && r.json.blob.version === 21, 'n9 both beside hash: a push at "hash" is the copy at "both"', r.status);
  await push(B, w, copy(w, 22, 3));
  r = await read(H, w, '/backup/meta');
  check(r.json.version === 22 && !s.has('backup:' + w.pub), 'n9 both beside hash: a push at "both" is the copy at "hash", folded again', r);
  await forget(H, w);
  r = await read(B, w, '/backup/meta');
  check(r.json.found === false, 'n9 both beside hash: a forget at "hash" is a forget at "both"', r);
  await push(B, w, copy(w, 1, 4));
  await forget(B, w);
  r = await read(H, w, '/backup/meta');
  check(r.json.found === false, 'n9 both beside hash: a forget at "both" is a forget at "hash"', r);
}

// ── the counts; the mirror's rule ──────────────────────────────────────────────────────────────────────────────────
{
  const s = mkStore(), d = door(s), a = wallet(), b = wallet();
  setRaw(s, 'backup:' + a.pub, copy(a, 1, 1));
  await push(d, b, copy(b, 1, 1));
  let r = await call(d, 'GET', '/backup/names');
  check(r.status === 200 && r.json.mode === 'key' && r.json.by_key === 2 && r.json.by_hash === 1 && r.json.unnamed === 1, 'n10 /backup/names: the step and three counts, no names', r);
  r = await call(door(s, 'hash'), 'GET', '/backup/names');
  check(r.json.mode === 'hash' && (await call(door(s, 'BOTH'), 'GET', '/backup/names')).json.mode === 'both' && (await call(door(s, 'anything'), 'GET', '/backup/names')).json.mode === 'key', 'n10 the step is key unless it is set to both or hash', r);
  const enc = (o) => new TextEncoder().encode(JSON.stringify(o));
  check(recordAllows('bk:' + a.name, enc({ version: 4 }), enc({ version: 5 })) === false && recordAllows('bk:' + a.name, enc({ version: 6 }), enc({ version: 5 })) === true, 'n13 the mirror never takes an entry named by a hash back to a lower number');
}

console.log(fails ? `FAIL · test-round10 · ${fails} failed` : 'GATE PASS · test-round10 (n1–n13): a copy\'s name is a hash — key, both, hash; two doors one step apart agree');
process.exit(fails ? 1 : 0);
