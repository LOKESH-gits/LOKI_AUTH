'use strict';
/* A stand-in for the parts of the Supabase Storage REST API that LOKI_AUTH uses, so profile-photo tests can run without a Supabase
   project, a network, or any real credential. It is installed by replacing global.fetch for ONE host (the backend runs inside the test
   process) and, for the browser, by Playwright routing that host to the same in-memory store.

   What it models (taken from Supabase's documentation, not from a live project):
     * every request must carry a valid `apikey` header: a new-style `sb_secret_...` key OR a legacy service_role JWT;
     * new-style keys are NOT JWTs: "Send publishable and secret keys on the apikey header, not on Authorization: Bearer ... anything that
       tries to verify one as a JWT fails" (https://supabase.com/docs/guides/getting-started/api-keys). In `strict` mode the fake therefore
       rejects an Authorization: Bearer value that is not JWT-shaped (three dot-separated segments), the way a JWT verifier would;
       in `lenient` mode it ignores such a header. Which one the real Storage service behaves like is NOT proven by this file.
     * bucket rules from the brief: public bucket, 5 MB limit, image/jpeg, image/png, image/webp, image/avif only;
     * x-upsert: false means a second upload to the same path is refused (409);
     * public GET of an uploaded object, listing a folder, and object deletion (single and bulk). Tests can age an object with
       ageObject(path, ms) to exercise the orphan sweep. */
const crypto = require('node:crypto');
const b64 = o => Buffer.from(JSON.stringify(o)).toString('base64url');

function makeJwt(role) { return b64({ alg: 'HS256', typ: 'JWT' }) + '.' + b64({ role, iss: 'supabase', iat: 1700000000, exp: 4102444800 }) + '.' + crypto.randomBytes(24).toString('base64url'); }
const looksLikeJwt = v => /^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$/.test(v);

function createFakeSupabase(opts) {
  opts = opts || {};
  const host = opts.host || 'https://fake-project.supabase.co', bucket = opts.bucket || 'loki-feast-creator';
  const secretKey = opts.secretKey || 'sb_secret_' + crypto.randomBytes(18).toString('base64url');
  const legacyJwt = opts.legacyJwt || makeJwt('service_role');
  const state = { mode: opts.mode || 'strict', privateBucket: false, failWhen: null, objects: new Map(), calls: [], failNext: [], accepted: [secretKey, legacyJwt] };
  const ALLOWED = ['image/jpeg', 'image/png', 'image/webp', 'image/avif'], LIMIT = 5 * 1024 * 1024;
  const json = (status, body) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

  function authorize(h) {
    const apikey = h.apikey || '', bearer = (h.authorization || '').replace(/^Bearer\s+/i, '');
    if (!apikey && !bearer) return json(401, { statusCode: '401', error: 'Unauthorized', message: 'No API key found in request' });
    if (h.authorization) {
      if (state.mode === 'strict' && !looksLikeJwt(bearer)) return json(401, { statusCode: '401', error: 'Unauthorized', message: 'Invalid Compact JWS' });
      if (looksLikeJwt(bearer) && !state.accepted.includes(bearer)) return json(401, { statusCode: '401', error: 'Unauthorized', message: 'invalid signature' });
    }
    const key = apikey || bearer;
    if (!state.accepted.includes(key)) return json(401, { statusCode: '401', error: 'Unauthorized', message: 'Invalid API key' });
    return null;
  }
  function parse(url) {
    const u = new URL(url), p = u.pathname;
    let m = /^\/storage\/v1\/object\/public\/([^/]+)\/(.+)$/.exec(p); if (m) return { kind: 'public', bucket: m[1], path: decodeURIComponent(m[2]) };
    m = /^\/storage\/v1\/object\/list\/([^/]+)$/.exec(p); if (m) return { kind: 'list', bucket: m[1] };
    m = /^\/storage\/v1\/object\/([^/]+)\/(.+)$/.exec(p); if (m) return { kind: 'object', bucket: m[1], path: m[2].split('/').map(decodeURIComponent).join('/') };
    m = /^\/storage\/v1\/object\/([^/]+)$/.exec(p); if (m) return { kind: 'bulk', bucket: m[1] };
    return { kind: 'other' };
  }
  /* The fetch used by the backend (Node) */
  async function handle(input, init) {
    init = init || {};
    const url = String(input && input.url || input), method = (init.method || 'GET').toUpperCase();
    const headers = {}; new Headers(init.headers || {}).forEach((v, k) => { headers[k.toLowerCase()] = v; });
    const body = init.body == null ? null : Buffer.from(init.body);
    const call = { method, url, headers, bytes: body ? body.length : 0, status: 0 }; state.calls.push(call);
    const finish = r => { call.status = r.status; return r; };
    if (state.failNext.length) { const f = state.failNext.shift(); if (f === 'network') { call.status = -1; throw new TypeError('fetch failed'); } return finish(json(f, { statusCode: String(f), error: 'Injected', message: 'injected failure' })); }
    const t = parse(url);
    if (state.failWhen) { const f = state.failWhen({ method, url, kind: t.kind }); if (f) return finish(json(f, { statusCode: String(f), error: 'Injected', message: 'injected failure' })); }
    if (t.kind === 'public') {
      if (state.privateBucket) return finish(json(400, { statusCode: '404', error: 'Bucket not found', message: 'Bucket not found' }));
      const o = state.objects.get(t.bucket + '/' + t.path); if (!o) return finish(json(404, { statusCode: '404', error: 'not_found', message: 'Object not found' }));
      return finish(new Response(o.body, { status: 200, headers: { 'content-type': o.type, 'cache-control': o.cache || 'public, max-age=3600' } }));
    }
    const bad = authorize(headers); if (bad) return finish(bad);
    if (t.kind === 'object' && method === 'POST') {
      if (t.bucket !== bucket) return finish(json(404, { statusCode: '404', error: 'Bucket not found', message: 'Bucket not found' }));
      const type = headers['content-type'] || '';
      if (!ALLOWED.includes(type)) return finish(json(415, { statusCode: '415', error: 'invalid_mime_type', message: 'mime type ' + type + ' is not supported' }));
      if (!body || body.length > LIMIT) return finish(json(413, { statusCode: '413', error: 'Payload too large', message: 'The object exceeded the maximum allowed size' }));
      const k = t.bucket + '/' + t.path;
      if (state.objects.has(k) && headers['x-upsert'] !== 'true') return finish(json(409, { statusCode: '409', error: 'Duplicate', message: 'The resource already exists' }));
      state.objects.set(k, { body, type, cache: headers['cache-control'], createdAt: Date.now() });
      return finish(json(200, { Key: k, Id: crypto.randomUUID() }));
    }
    if (t.kind === 'object' && method === 'DELETE') { const k = t.bucket + '/' + t.path; const had = state.objects.delete(k); return finish(had ? json(200, { message: 'Successfully deleted' }) : json(404, { statusCode: '404', error: 'not_found', message: 'Object not found' })); }
    if (t.kind === 'bulk' && method === 'DELETE') { let prefixes = []; try { prefixes = JSON.parse(body.toString()).prefixes || []; } catch (e) { } const gone = []; prefixes.forEach(p => { if (state.objects.delete(t.bucket + '/' + p)) gone.push({ name: p }); }); return finish(json(200, gone)); }
    if (t.kind === 'list' && method === 'POST') {
      let q = {}; try { q = JSON.parse(body.toString()); } catch (e) { }
      const prefix = String(q.prefix || '').replace(/\/?$/, '/'), rows = [];
      state.objects.forEach((o, k) => { if (k.startsWith(t.bucket + '/' + prefix)) { const rest = k.slice((t.bucket + '/' + prefix).length); if (rest && !rest.includes('/')) rows.push({ name: rest, created_at: new Date(o.createdAt || Date.now()).toISOString() }); } });
      return finish(json(200, rows.slice(q.offset || 0, (q.offset || 0) + (q.limit || 100))));
    }
    return finish(json(404, { statusCode: '404', error: 'not_found', message: 'No route' }));
  }
  const originalFetch = global.fetch;
  function install() { global.fetch = (input, init) => (String(input && input.url || input).startsWith(host + '/') ? handle(input, init) : originalFetch(input, init)); }
  function uninstall() { global.fetch = originalFetch; }
  /* For the browser: serve public image URLs from the same store */
  async function route(ctx) {
    await ctx.route(host + '/**', async r => {
      const req = r.request(), res = await handle(req.url(), { method: req.method(), headers: req.headers(), body: req.postDataBuffer() });
      const buf = Buffer.from(await res.arrayBuffer()); const h = {}; res.headers.forEach((v, k) => { h[k] = v; });
      await r.fulfill({ status: res.status, headers: Object.assign(h, { 'access-control-allow-origin': '*' }), body: buf });
    });
  }
  return { host, bucket, secretKey, legacyJwt, state, install, uninstall, route, publicUrl: p => host + '/storage/v1/object/public/' + bucket + '/' + p, has: p => state.objects.has(bucket + '/' + p), count: () => state.objects.size, calls: () => state.calls, ageObject: (p, ms) => { const o = state.objects.get(bucket + '/' + p); if (o) o.createdAt -= ms; }, paths: () => [...state.objects.keys()].map(k => k.slice(bucket.length + 1)), reset: () => { state.objects.clear(); state.calls.length = 0; state.failNext.length = 0; }, setMode: m => { state.mode = m; }, setPrivate: v => { state.privateBucket = !!v; }, failWhen: fn => { state.failWhen = fn; } };
}
module.exports = { createFakeSupabase, makeJwt, looksLikeJwt };
