'use strict';
/* Supabase Storage client for LOKI_AUTH. Server side only: the key never leaves this process and is never logged or returned.

   Which credential goes in which header (Supabase, "Understanding API keys"):
     * new secret key  "sb_secret_..."  is NOT a JWT. It goes ONLY in the `apikey` header. Supabase: "Send publishable and secret keys on
       the apikey header, not on Authorization: Bearer. Because the keys aren't JWTs, anything that tries to verify one as a JWT fails."
     * legacy key  "service_role" JWT  is a JWT. It goes in `apikey` AND as `Authorization: Bearer`.
   The two formats are told apart by their shape, and a key that is neither (a publishable key, an anon JWT, a typo) is refused at start-up
   with a message that never contains the key. */
const crypto = require('node:crypto');

const DEFAULT_BUCKET = 'loki-feast-creator';
const KEY_RE = /^creator\/([A-Za-z0-9_-]+)\/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.jpg$/;

class StorageError extends Error {
  constructor(op, status) { super('Storage ' + op + ' failed (' + (status ? 'HTTP ' + status : 'network or timeout') + ')'); this.name = 'StorageError'; this.op = op; this.status = status || 0; }
}

function classifyKey(key) {
  const k = String(key || '');
  if (/^sb_secret_[A-Za-z0-9_-]{8,}$/.test(k)) return { kind: 'secret' };
  if (/^sb_publishable_/.test(k)) return { error: 'a publishable key was supplied, but the server needs the secret key (sb_secret_...)' };
  const parts = k.split('.');
  if (parts.length === 3 && parts.every(p => /^[A-Za-z0-9_-]+$/.test(p))) {
    let role = '';
    try { role = String(JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')).role || ''); } catch { return { error: 'the JWT is not readable' }; }
    if (role === 'service_role') return { kind: 'legacy-jwt' };
    if (role === 'anon') return { error: 'the public anon key was supplied, but the server needs the secret key' };
    return { error: 'the JWT does not have the service_role role' };
  }
  return { error: 'it is neither a Supabase secret key (sb_secret_...) nor a legacy service_role JWT' };
}

function createStorage({ url, key, bucket = DEFAULT_BUCKET, timeoutMs = 15000 }) {
  const cls = classifyKey(key);
  if (cls.error) throw new Error('SUPABASE_SECRET_KEY cannot be used: ' + cls.error);
  const base = String(url).replace(/\/+$/, '');
  const enc = p => p.split('/').map(encodeURIComponent).join('/');
  const authHeaders = extra => Object.assign({ apikey: key }, cls.kind === 'legacy-jwt' ? { Authorization: 'Bearer ' + key } : {}, extra);

  async function call(op, path, init) {
    let res;
    try { res = await globalThis.fetch(base + path, Object.assign({ signal: AbortSignal.timeout(timeoutMs) }, init)); }
    catch { throw new StorageError(op, 0); }
    return res;
  }
  const publicPath = mediaKey => '/storage/v1/object/public/' + bucket + '/' + enc(mediaKey);
  return {
    bucket, keyKind: cls.kind,
    publicUrl: mediaKey => base + publicPath(mediaKey),
    /* The media key of one of THIS creator's uploaded photos, or null for any other URL. */
    ownedKey(photoUrl, creatorId) {
      const prefix = base + '/storage/v1/object/public/' + bucket + '/';
      if (typeof photoUrl !== 'string' || !photoUrl.startsWith(prefix)) return null;
      let path; try { path = decodeURIComponent(photoUrl.slice(prefix.length)); } catch { return null; }
      const m = KEY_RE.exec(path); return m && m[1] === creatorId ? path : null;
    },
    async upload(mediaKey, bytes) {
      const res = await call('upload', '/storage/v1/object/' + bucket + '/' + enc(mediaKey), {
        method: 'POST', body: bytes,
        headers: authHeaders({ 'Content-Type': 'image/jpeg', 'Cache-Control': 'public, max-age=31536000, immutable', 'x-upsert': 'false' })
      });
      if (!res.ok) { await res.arrayBuffer().catch(() => { }); throw new StorageError('upload', res.status); }
    },
    async remove(mediaKeys) {
      if (!mediaKeys.length) return;
      const res = await call('delete', '/storage/v1/object/' + bucket, { method: 'DELETE', headers: authHeaders({ 'Content-Type': 'application/json' }), body: JSON.stringify({ prefixes: mediaKeys }) });
      if (!res.ok) { await res.arrayBuffer().catch(() => { }); throw new StorageError('delete', res.status); }
    },
    /* Objects directly inside a creator's folder: [{ name, createdAt }] */
    async list(prefix) {
      const res = await call('list', '/storage/v1/object/list/' + bucket, { method: 'POST', headers: authHeaders({ 'Content-Type': 'application/json' }), body: JSON.stringify({ prefix, limit: 100, offset: 0 }) });
      if (!res.ok) { await res.arrayBuffer().catch(() => { }); throw new StorageError('list', res.status); }
      const rows = await res.json().catch(() => []);
      return (Array.isArray(rows) ? rows : []).filter(r => r && typeof r.name === 'string').map(r => ({ name: r.name, createdAt: Date.parse(r.created_at || '') || 0 }));
    },
    async readPublic(mediaKey) {
      const res = await call('read', publicPath(mediaKey), { method: 'GET' });
      const type = res.headers.get('content-type') || ''; await res.arrayBuffer().catch(() => { });
      return { status: res.status, type };
    },
    newMediaKey: creatorId => 'creator/' + creatorId + '/' + crypto.randomUUID() + '.jpg'
  };
}
module.exports = { createStorage, classifyKey, StorageError, DEFAULT_BUCKET, KEY_RE };
