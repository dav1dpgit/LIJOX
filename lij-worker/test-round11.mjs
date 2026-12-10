// test-round11.mjs — lij-worker 0.27.0 (S76 Mon 2026-12-07, DP 13:50 "Go on F and continue"; docs/design/public-keys/
// public-keys-repair-r3.md): A WALLET MOVES FROM ITS OLD BACKUP KEY TO ITS NEW ONE.
//   · both keys sign; the store keeps ONE copy under the new name and a pointer under the old name
//   · every request signed by the old key is answered from, and written to, that one copy — a phone on a build from
//     before engine v404 is still told the number of the newest copy
//   · only a door on "hash" takes a move; a door on "both" follows a pointer
// Run: node test-round11.mjs   (CI runs it before the deploy; a red here blocks)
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


const digestMove = (nonce, pk, other) => sha(Buffer.concat([Buffer.from('lij-backup-v3'), Buffer.from('backup-move'), Buffer.from(nonce, 'hex'), Buffer.from(pk, 'hex'), Buffer.from(other, 'hex')]));
// the move as engine v404 sends it: the old key's challenge by GET (as that key always asked), the new key's by its name
const move = async (env, o, n, twist) => {
  const on = await chalOld(env, o), nn = await chalNew(env, n);
  const body = { old: { pubkey_hex: o.pub, nonce: on, signature: sign(o, digestMove(on, o.pub, n.name)) }, new: { pubkey_hex: n.pub, nonce: nn, signature: sign(n, digestMove(nn, n.pub, o.name)) } };
  if (twist) twist(body, { on, nn });
  const r = await call(env, 'POST', '/backup/moved', body);
  r.sent = body;
  return r;
};
const keysWith = (s, frag) => [...s.keys()].filter((k) => k.includes(frag));

// ── a move with a copy ─────────────────────────────────────────────────────────────────────────────────────────────
{
  const s = mkStore(), H = door(s, 'hash'), o = wallet(), n = wallet();
  await push(H, o, copy(o, 7314, 1));
  const before = rec(s, 'bk:' + o.name);
  let r = await move(H, o, n);
  const cp = rec(s, 'bk:' + n.name), pt = rec(s, 'bk:' + o.name);
  check(r.status === 200 && r.json.ok === true && r.json.moved === true && r.json.version === 7314, 'm1 the move is taken on both signatures and names the number of the copy that stands', r.json);
  check(cp && cp.version === 7314 && cp.pubkey_hex === n.name && cp.fingerprint === before.fingerprint && JSON.stringify(cp.accepted) === JSON.stringify(before.accepted) && JSON.stringify(cp.encrypted_data) === JSON.stringify(before.encrypted_data), 'm1 the copy under the new name is the copy held: its bytes, number, fingerprint and record of uploads', cp && cp.version);
  check(pt && pt.moved_to === n.name && pt.encrypted_data === undefined && keysWith(s, o.pub).length === 0 && keysWith(s, n.pub).length === 0, 'm1 the old name holds a pointer and nothing else; no entry carries either public key', [...s.keys()]);
  r = await call(H, 'POST', '/backup/exists', { id: o.name });
  const r2 = await call(H, 'POST', '/backup/exists', { id: n.name });
  check(r.json.found === false && r.json.moved === true && r.json.ready === true && r2.json.found === true && r2.json.moved === false, 'm14 /backup/exists: the old name says moved, the new name says found; a door on "hash" says ready', [r.json, r2.json]);

  r = await read(H, o, '/backup/meta');
  check(r.status === 200 && r.json.found === true && r.json.version === 7314 && r.json.fingerprint === before.fingerprint, 'm2 a question signed by the OLD key is answered from the one copy', r.json);
  await push(H, n, copy(n, 7315, 2, n.name), chalNew);
  r = await read(H, o, '/backup/meta');
  const rf = await read(H, o, '/backup/fetch');
  check(r.json.version === 7315 && rf.json.found === true && rf.json.blob.version === 7315, 'm3 after the moved wallet uploads, a phone on an older build is told the new number and can load that copy', r.json);
  r = await push(H, o, copy(o, 7313, 3));
  check(r.status === 409 && r.json.existing_version === 7315, 'm5 a lower upload signed by the old key is refused and names the copy held', r.json);
  r = await push(H, o, copy(o, 7316, 4));
  check(r.status === 200 && rec(s, 'bk:' + n.name).version === 7316 && rec(s, 'bk:' + n.name).pubkey_hex === n.name && rec(s, 'bk:' + o.name).moved_to === n.name && keysWith(s, 'backup:').length === 0, 'm4 a higher upload signed by the old key goes into the one copy; the pointer stands; no entry named by a key', [...s.keys()]);
  r = await read(H, n, '/backup/meta', chalNew);
  check(r.json.version === 7316 && r.json.accepted.length === 3, 'm4 and the moved wallet is told that number, with the record of all three uploads', r.json);

  r = await move(H, o, n);
  check(r.status === 200 && r.json.already === true, 'm7 the same move again is answered "already"', r.json);
  const z = wallet();
  r = await move(H, o, z);
  check(r.status === 409 && rec(s, 'bk:' + o.name).moved_to === n.name && !s.has('bk:' + z.name), 'm7 a key that has moved cannot move again to another name', r.json);
  r = await move(H, n, z);
  check(r.status === 200 && rec(s, 'bk:' + n.name).moved_to === z.name, 'm7 (the new key itself may move on, as any key with a copy may)', r.json);
  r = await read(H, o, '/backup/meta');
  check(r.json.found === false, 'm7 a pointer is followed once: a pointer to a pointer answers no copy, never a loop', r.json);
}

// ── the signatures ─────────────────────────────────────────────────────────────────────────────────────────────────
{
  const s = mkStore(), H = door(s, 'hash'), o = wallet(), n = wallet(), x = wallet();
  await push(H, o, copy(o, 5, 1));
  const untouched = () => rec(s, 'bk:' + o.name).version === 5 && !s.has('bk:' + n.name) && !s.has('bk:' + x.name);
  let r = await move(H, o, n, (b, c) => { b.old.signature = sign(o, digestMove(c.on, o.pub, x.name)); });
  check(r.status === 401 && untouched(), 'm6 the old key signed for another partner: refused', r.json);
  r = await move(H, o, n, (b) => { b.new.signature = b.old.signature; });
  check(r.status === 401 && untouched(), 'm6 the new key did not sign: refused', r.json);
  r = await move(H, o, n, (b, c) => { b.new = { pubkey_hex: x.pub, nonce: c.nn, signature: sign(x, digestMove(c.nn, x.pub, o.name)) }; });
  check(r.status === 401 && untouched(), 'm6 a third key on the new key\'s challenge: refused', r.json);
  r = await move(H, o, o);
  check(r.status === 400 && untouched(), 'm6 a key cannot move to itself', r.json);
  const good = await move(H, o, n);
  s.set('bk:' + o.name, { v: JSON.stringify(copy(o, 5, 1, o.name)), meta: null }); s.delete('bk:' + n.name);   // put back, then send the very same body again
  r = await call(H, 'POST', '/backup/moved', good.sent);
  check(good.status === 200 && r.status === 401 && rec(s, 'bk:' + o.name).version === 5, 'm6 the same signed body a second time: its challenges are used up', r.json);
  r = await call(H, 'POST', '/backup/meta', { pubkey_hex: o.pub, nonce: await chalOld(H, o), signature: sign(o, digestMove(await chalOld(H, o), o.pub, n.name)) });
  check(r.status === 401, 'm6 a move signature is no use as a read', r.json);
}

// ── a door that is not on "hash" ───────────────────────────────────────────────────────────────────────────────────
for (const mode of ['both', 'key']) {
  const s = mkStore(), D = door(s, mode), o = wallet(), n = wallet();
  await push(D, o, copy(o, 9, 1));
  const snap = JSON.stringify([...s.entries()].filter(([k]) => !k.startsWith('bkpchal:')).map(([k, v]) => [k, v.v]));
  const r = await move(D, o, n);
  check(r.status === 409 && r.json.mode === mode && JSON.stringify([...s.entries()].filter(([k]) => !k.startsWith('bkpchal:')).map(([k, v]) => [k, v.v])) === snap, 'm8 a door on "' + mode + '" does not take a move, and changes nothing', r.json);
}

// ── a move with no copy; a forget ──────────────────────────────────────────────────────────────────────────────────
{
  const s = mkStore(), H = door(s, 'hash'), o = wallet(), n = wallet();
  let r = await move(H, o, n);
  check(r.status === 200 && r.json.version === null && rec(s, 'bk:' + o.name).moved_to === n.name && !s.has('bk:' + n.name), 'm9 a move with no copy leaves the pointer alone', r.json);
  r = await read(H, o, '/backup/meta');
  check(r.json.found === false, 'm9 the old key is told: no copy', r.json);
  await push(H, o, copy(o, 3, 1));
  r = await read(H, n, '/backup/meta', chalNew);
  check(r.json.found === true && r.json.version === 3 && rec(s, 'bk:' + o.name).moved_to === n.name, 'm9 an upload signed by the old key becomes the one copy under the new name', r.json);
  r = await forget(H, o);
  const r2 = await read(H, n, '/backup/meta', chalNew);
  check(r.json.existed === true && r2.json.found === false && rec(s, 'bk:' + o.name).moved_to === n.name && !s.has('bk:' + n.name), 'm10 a forget signed by the old key removes the one copy; the pointer stays', [r.json, r2.json]);
  await push(H, n, copy(n, 4, 1, n.name), chalNew);
  r = await forget(H, n, chalNew);
  check(r.json.existed === true && (await read(H, o, '/backup/meta')).json.found === false, 'm10 a forget signed by the new key: the old key is told no copy', r.json);
}

// ── two doors on one store: "hash" took the move, the other is still on "both" ─────────────────────────────────────
{
  const s = mkStore(), H = door(s, 'hash'), B = door(s, 'both'), o = wallet(), n = wallet();
  await push(B, o, copy(o, 20, 1));
  let r = await move(H, o, n);
  check(r.status === 200 && r.json.version === 20 && !s.has('backup:' + o.pub), 'm11 the door on "hash" folds the entry named by the old key and takes the move', r.json);
  r = await read(B, o, '/backup/meta');
  check(r.json.found === true && r.json.version === 20, 'm11 the door on "both" answers the old key from the one copy', r.json);
  await push(B, o, copy(o, 21, 2));
  check(rec(s, 'bk:' + n.name).version === 21 && !s.has('backup:' + o.pub) && rec(s, 'bk:' + o.name).moved_to === n.name, 'm11 an upload signed by the old key at "both" goes into the one copy and writes no entry named by that key', [...s.keys()]);
  await push(B, n, copy(n, 22, 3, n.name), chalNew);
  r = await read(H, o, '/backup/meta');
  check(r.json.version === 22 && rec(s, 'backup:' + n.pub).version === 22, 'm11 an upload signed by the new key at "both" (which still writes its entry named by the key) is the copy at "hash" for both keys', r.json);
  s.set('backup:' + o.pub, { v: JSON.stringify(copy(o, 99, 9)), meta: { c: 1 } });   // an entry named by the moved key turns up
  r = await read(B, o, '/backup/meta');
  check(r.json.version === 22 && !s.has('backup:' + o.pub), 'm12 an entry named by a key that has moved is removed and is never the copy', r.json);
  const enc = (x) => new TextEncoder().encode(JSON.stringify(x));
  check(recordAllows('bk:' + o.name, enc({ moved_to: n.name, moved_at: 1 }), enc({ version: 5 })) === true, 'm13 the mirror lets a pointer take the place of a copy');
}

console.log(fails ? `FAIL · test-round11 · ${fails} failed` : 'GATE PASS · test-round11 (m1–m14): a wallet moves to its new backup key — one copy, a pointer under the old name, both keys sign');
process.exit(fails ? 1 : 0);
