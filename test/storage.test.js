'use strict';
/* Profile-photo storage: every check below talks to the real LOKI_AUTH app, with a stand-in for the Supabase Storage REST API (see
   test/support/fake-supabase.js). It proves how THIS server behaves; it cannot prove how a live Supabase project behaves. That is what
   POST /api/feast/media/selftest is for, and it must be run once against the real project after deployment. */
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { start, account } = require('./helpers');
const { createFakeSupabase, makeJwt } = require('./support/fake-supabase');
const { createStorage, classifyKey } = require('../src/storage');
const { inspectJpeg } = require('../src/jpeg');
const GOOD = require('../src/selftest-image');

const SIZE = 10 * 60e3;

async function setup(opts = {}) {
  const fake = createFakeSupabase(opts.fake);
  fake.install();
  const key = opts.legacy ? fake.legacyJwt : fake.secretKey;
  const env = opts.unconfigured ? {} : { SUPABASE_URL: fake.host, SUPABASE_SECRET_KEY: key };
  const app = await start(env);
  const creator = app.client();
  assert.equal((await creator.post('/api/auth/register', account('photo_creator'))).status, 201);
  await app.db.run("UPDATE users SET role='creator' WHERE username='photo_creator'");
  const ordinary = app.client();
  assert.equal((await ordinary.post('/api/auth/register', account('just_a_user'))).status, 201);
  const visitor = app.client();
  const me = await creator.get('/api/creator/me');
  const creatorId = me.body.data.creator.id;
  const secrets = [key, fake.secretKey, fake.legacyJwt];
  const texts = [];
  async function upload(bytes = GOOD, extra = {}, as = creator) {
    const g = await as.post('/api/feast/media/grants', { action: 'upload' });
    if (g.status !== 201) return { grant: g, up: null };
    const grant = g.body.data.grant;
    const up = await as.post('/api/feast/media/upload', Object.assign({ token: grant.token, mediaKey: grant.mediaKey, contentType: 'image/jpeg', imageBase64: bytes.toString('base64') }, extra));
    texts.push(up.text);
    return { grant, up };
  }
  const saveProfile = (photo, as = creator) => as.put('/api/feast/profile', { profile: { name: 'Lokesh B', role: 'Cook', intro: 'Hello', philosophy: 'Slow', why: 'Stories', photo } });
  const keyOf = url => decodeURIComponent(new URL(url).pathname.split('/public/' + fake.bucket + '/')[1]);
  const stop = async () => { fake.uninstall(); await app.stop(); };
  const drain = () => app.app.drain();
  const resetLimits = () => app.db.run('DELETE FROM rate_limits');
  const noLeak = () => {
    const blob = texts.concat(app.logs).join('\n');
    for (const s of secrets) assert.ok(!blob.includes(s), 'a credential appeared in a response or log');
  };
  return { fake, app, creator, ordinary, visitor, creatorId, upload, saveProfile, keyOf, stop, noLeak, key, texts, drain, resetLimits };
}

/* JPEG helpers */
const withSize = (buf, w, h) => { const b = Buffer.from(buf); for (let i = 2; i < b.length - 9; i++) if (b[i] === 0xff && b[i + 1] === 0xc0) { b.writeUInt16BE(h, i + 5); b.writeUInt16BE(w, i + 7); return b; } throw new Error('no SOF0'); };
const PNG = Buffer.concat([Buffer.from('89504e470d0a1a0a', 'hex'), crypto.randomBytes(300)]);

test('the picture inspector accepts a real JPEG and refuses everything that only looks like one', () => {
  assert.deepEqual(inspectJpeg(GOOD), { width: 16, height: 16 });
  const refused = {
    'PNG with JPEG start and end markers': Buffer.concat([Buffer.from([0xff, 0xd8]), PNG, Buffer.from([0xff, 0xd9])]),
    'four-byte file': Buffer.from([0xff, 0xd8, 0xff, 0xd9]),
    'truncated': GOOD.subarray(0, GOOD.length - 40),
    'trailing data after the end marker': Buffer.concat([GOOD, Buffer.from('<script>alert(1)</script>')]),
    'text': Buffer.from('<?php system($_GET[0]); ?>'.repeat(10)),
    'absurd dimensions': withSize(GOOD, 60000, 60000),
    'zero dimensions': withSize(GOOD, 0, 0),
    'empty': Buffer.alloc(0)
  };
  for (const [name, buf] of Object.entries(refused)) assert.throws(() => inspectJpeg(buf), Error, name);
});

test('Supabase credentials: a secret key is sent only in apikey; a legacy JWT in apikey and Authorization', async () => {
  const seen = [];
  const original = globalThis.fetch;
  globalThis.fetch = async (url, init) => { seen.push(init.headers); return new Response('{}', { status: 200 }); };
  try {
    const secret = 'sb_secret_TEST_ONLY_not_a_real_key', legacy = makeJwt('service_role');
    await createStorage({ url: 'https://x.supabase.co', key: secret }).upload('creator/a/b.jpg', GOOD);
    await createStorage({ url: 'https://x.supabase.co', key: legacy }).upload('creator/a/b.jpg', GOOD);
    assert.equal(seen[0].apikey, secret);
    assert.ok(!('Authorization' in seen[0]), 'a sb_secret_ key must never be sent as a Bearer token');
    assert.equal(seen[1].apikey, legacy);
    assert.equal(seen[1].Authorization, 'Bearer ' + legacy);
    for (const h of seen) { assert.equal(h['Content-Type'], 'image/jpeg'); assert.equal(h['x-upsert'], 'false'); assert.match(h['Cache-Control'], /max-age=31536000/); }
  } finally { globalThis.fetch = original; }
  assert.deepEqual(classifyKey('sb_secret_TEST_ONLY_not_a_real_key'), { kind: 'secret' });
  assert.deepEqual(classifyKey(makeJwt('service_role')), { kind: 'legacy-jwt' });
  for (const bad of ['', 'sb_publishable_TEST_ONLY_not_a_real_key', makeJwt('anon'), makeJwt('authenticated'), 'a.b.c', 'plain-text']) assert.ok(classifyKey(bad).error, bad);
});

test('the Bearer-with-secret-key request that the supplied backend sent is rejected by a JWT-verifying Storage', async () => {
  const fake = createFakeSupabase(); fake.install();
  try {
    const r = await fetch(fake.host + '/storage/v1/object/' + fake.bucket + '/creator/a/b.jpg', { method: 'POST', headers: { apikey: fake.secretKey, Authorization: 'Bearer ' + fake.secretKey, 'Content-Type': 'image/jpeg' }, body: GOOD });
    assert.equal(r.status, 401);
    const ok = await fetch(fake.host + '/storage/v1/object/' + fake.bucket + '/creator/a/b.jpg', { method: 'POST', headers: { apikey: fake.secretKey, 'Content-Type': 'image/jpeg' }, body: GOOD });
    assert.equal(ok.status, 200);
  } finally { fake.uninstall(); }
});

test('only the signed-in creator can upload; nothing reaches Storage for anyone else', async () => {
  const t = await setup();
  try {
    const calls = t.fake.calls().length;
    const anon = await t.visitor.post('/api/feast/media/upload', { token: 'x'.repeat(40), mediaKey: 'creator/x/' + crypto.randomUUID() + '.jpg', contentType: 'image/jpeg', imageBase64: GOOD.toString('base64') });
    assert.equal(anon.status, 401);
    const user = await t.ordinary.post('/api/feast/media/upload', { token: 'x'.repeat(40), mediaKey: 'creator/x/' + crypto.randomUUID() + '.jpg', contentType: 'image/jpeg', imageBase64: GOOD.toString('base64') });
    assert.equal(user.status, 403); assert.equal(user.body.error.code, 'CREATOR_REQUIRED');
    for (const who of [t.visitor, t.ordinary]) {
      const g = await who.post('/api/feast/media/grants', { action: 'upload' }); assert.ok([401, 403].includes(g.status));
      const s = await who.post('/api/feast/media/selftest', {}); assert.ok([401, 403].includes(s.status));
      const p = await t.saveProfile('', who); assert.ok([401, 403].includes(p.status));
    }
    assert.equal(t.fake.calls().length, calls, 'Storage must not be contacted for unauthorised requests');
    assert.equal(t.fake.count(), 0);
  } finally { await t.stop(); }
});

test('an upload stores the exact bytes under the creator folder, with the right headers and no leaked credential', async () => {
  const t = await setup();
  try {
    const { grant, up } = await t.upload();
    assert.equal(up.status, 200, up.text);
    assert.match(grant.mediaKey, new RegExp('^creator/' + t.creatorId + '/[0-9a-f-]{36}\\.jpg$'));
    assert.equal(up.body.data.photo, t.fake.publicUrl(grant.mediaKey));
    assert.ok(t.fake.has(grant.mediaKey));
    assert.deepEqual(t.fake.state.objects.get(t.fake.bucket + '/' + grant.mediaKey).body, GOOD);
    const call = t.fake.calls().find(c => c.method === 'POST');
    assert.equal(call.headers.apikey, t.fake.secretKey);
    assert.equal(call.headers.authorization, undefined);
    assert.equal(call.headers['content-type'], 'image/jpeg');
    assert.equal(call.headers['x-upsert'], 'false');
    assert.equal(call.status, 200);
    t.noLeak();
  } finally { await t.stop(); }
});

test('a legacy service_role JWT works too, sent as apikey and Bearer', async () => {
  const t = await setup({ legacy: true });
  try {
    const { up } = await t.upload();
    assert.equal(up.status, 200, up.text);
    const call = t.fake.calls().find(c => c.method === 'POST');
    assert.equal(call.headers.apikey, t.fake.legacyJwt);
    assert.equal(call.headers.authorization, 'Bearer ' + t.fake.legacyJwt);
    t.noLeak();
  } finally { await t.stop(); }
});

test('invalid uploads are refused before Storage is contacted, and a refusal does not spend the grant', async () => {
  const t = await setup();
  try {
    const bad = {
      'a PNG': PNG,
      'a PNG wearing JPEG markers': Buffer.concat([Buffer.from([0xff, 0xd8]), PNG, Buffer.from([0xff, 0xd9])]),
      'a truncated JPEG': GOOD.subarray(0, GOOD.length - 40),
      'a JPEG with a script appended': Buffer.concat([GOOD, Buffer.from('<script>alert(1)</script>')]),
      'text': Buffer.from('hello'.repeat(50)),
      'a decompression bomb': withSize(GOOD, 60000, 60000),
      'over 2 MB': Buffer.concat([GOOD.subarray(0, GOOD.length - 2), Buffer.alloc(2 * 1024 * 1024), Buffer.from([0xff, 0xd9])])
    };
    for (const [name, bytes] of Object.entries(bad)) {
      await t.resetLimits();                           // refusals count towards the rate limit (tested separately); start each case fresh
      const { grant, up } = await t.upload(bytes);
      assert.equal(up.status, 422, name + ': ' + up.text);
      assert.equal(up.body.error.code, 'INVALID_MEDIA', name);
      // same grant, now with a good picture: still valid, because nothing was spent
      const retry = await t.creator.post('/api/feast/media/upload', { token: grant.token, mediaKey: grant.mediaKey, contentType: 'image/jpeg', imageBase64: GOOD.toString('base64') });
      assert.equal(retry.status, 200, name + ' retry: ' + retry.text);
    }
    await t.resetLimits();
    const other = await t.upload(GOOD, { contentType: 'image/png' }); assert.equal(other.up.status, 422);
    const notB64 = await t.upload(GOOD, { imageBase64: '!!!not base64!!!' }); assert.equal(notB64.up.status, 422);
    const empty = await t.upload(GOOD, { imageBase64: '' }); assert.equal(empty.up.status, 422);
    const huge = await t.upload(GOOD, { imageBase64: 'A'.repeat(2_800_004) }); assert.equal(huge.up.status, 422);
    const posts = t.fake.calls().filter(c => c.method === 'POST').length;
    assert.equal(posts, Object.keys(bad).length, 'only the good retries reached Storage');
    t.noLeak();
  } finally { await t.stop(); }
});

test('a grant is single-use, bound to one key and to uploads, and expires', async () => {
  const t = await setup();
  try {
    const { grant, up } = await t.upload();
    assert.equal(up.status, 200);
    const replay = await t.creator.post('/api/feast/media/upload', { token: grant.token, mediaKey: grant.mediaKey, contentType: 'image/jpeg', imageBase64: GOOD.toString('base64') });
    assert.equal(replay.status, 403); assert.equal(replay.body.error.code, 'INVALID_MEDIA_GRANT');

    await t.resetLimits();
    const g2 = (await t.creator.post('/api/feast/media/grants', { action: 'upload' })).body.data.grant;
    const elsewhere = 'creator/' + t.creatorId + '/' + crypto.randomUUID() + '.jpg';
    const wrongKey = await t.creator.post('/api/feast/media/upload', { token: g2.token, mediaKey: elsewhere, contentType: 'image/jpeg', imageBase64: GOOD.toString('base64') });
    assert.equal(wrongKey.status, 403);

    const foreign = await t.creator.post('/api/feast/media/upload', { token: g2.token, mediaKey: 'creator/someone-else/' + crypto.randomUUID() + '.jpg', contentType: 'image/jpeg', imageBase64: GOOD.toString('base64') });
    assert.equal(foreign.status, 422);
    for (const k of ['creator/../../etc/passwd', 'creator/' + t.creatorId + '/../x.jpg', 'other/' + t.creatorId + '/' + crypto.randomUUID() + '.jpg', 'creator/' + t.creatorId + '/' + crypto.randomUUID() + '.html', 'creator/' + t.creatorId + '/%2e%2e/x.jpg']) {
      const r = await t.creator.post('/api/feast/media/upload', { token: g2.token, mediaKey: k, contentType: 'image/jpeg', imageBase64: GOOD.toString('base64') });
      assert.equal(r.status, 422, k);
    }

    const del = (await t.creator.post('/api/feast/media/grants', { action: 'delete', mediaKey: grant.mediaKey })).body.data.grant;
    const asUpload = await t.creator.post('/api/feast/media/upload', { token: del.token, mediaKey: del.mediaKey, contentType: 'image/jpeg', imageBase64: GOOD.toString('base64') });
    assert.equal(asUpload.status, 403, 'a delete grant cannot authorise an upload');

    const g3 = (await t.creator.post('/api/feast/media/grants', { action: 'upload' })).body.data.grant;
    await t.app.db.run('UPDATE feast_media_grants SET expires_at=? WHERE token_hash=?', [Date.now() - 1, crypto.createHash('sha256').update(g3.token).digest('hex')]);
    const expired = await t.creator.post('/api/feast/media/upload', { token: g3.token, mediaKey: g3.mediaKey, contentType: 'image/jpeg', imageBase64: GOOD.toString('base64') });
    assert.equal(expired.status, 403);
    assert.equal(t.fake.count(), 1, 'only the first upload reached Storage');
  } finally { await t.stop(); }
});

test('Storage failures become a safe 502 that names no credential, and a new grant works afterwards', async () => {
  const t = await setup();
  try {
    for (const failure of [500, 401, 413, 'network']) {
      t.fake.state.failNext.push(failure);
      const { up } = await t.upload();
      assert.equal(up.status, 502, String(failure) + ': ' + up.text);
      assert.equal(up.body.error.code, 'MEDIA_UPLOAD_FAILED');
    }
    const { up } = await t.upload();
    assert.equal(up.status, 200, up.text);
    t.noLeak();
    assert.ok(t.app.logs.some(l => /Storage upload failed \(HTTP 500\)/.test(l)), 'the status is logged for the operator');
    assert.ok(t.app.logs.some(l => /network or timeout/.test(l)));
  } finally { await t.stop(); }
});

test('without Supabase configured, media routes answer 503 and a photo cannot be saved', async () => {
  const t = await setup({ unconfigured: true });
  try {
    const g = await t.creator.post('/api/feast/media/grants', { action: 'upload' });
    const up = await t.creator.post('/api/feast/media/upload', { token: g.body.data.grant.token, mediaKey: g.body.data.grant.mediaKey, contentType: 'image/jpeg', imageBase64: GOOD.toString('base64') });
    assert.equal(up.status, 503); assert.equal(up.body.error.code, 'MEDIA_STORAGE_NOT_CONFIGURED');
    assert.equal((await t.creator.post('/api/feast/media/selftest', {})).status, 503);
    assert.equal((await t.creator.get('/api/creator/me')).body.data.media.configured, false);
    assert.equal((await t.saveProfile('')).status, 200, 'text-only profile still saves');
    const photo = await t.saveProfile('https://example.com/me.jpg');
    assert.equal(photo.status, 422); assert.equal(photo.body.error.code, 'PHOTO_NOT_ALLOWED');
  } finally { await t.stop(); }
});

test('the profile photo can only be one this creator uploaded; links elsewhere are refused', async () => {
  const t = await setup();
  try {
    assert.equal((await t.creator.get('/api/creator/me')).body.data.media.configured, true);
    const refused = [
      ['an external website', 'https://example.com/me.jpg'],
      ['a tracking pixel', 'https://tracker.example/pixel.gif?visitor=1'],
      ['another project\'s storage', 'https://other-project.supabase.co/storage/v1/object/public/loki-feast-creator/creator/' + t.creatorId + '/' + crypto.randomUUID() + '.jpg'],
      ['another bucket', t.fake.host + '/storage/v1/object/public/other-bucket/creator/' + t.creatorId + '/' + crypto.randomUUID() + '.jpg'],
      ['another creator\'s folder', t.fake.publicUrl('creator/someone-else/' + crypto.randomUUID() + '.jpg')],
      ['a path-traversal URL', t.fake.host + '/storage/v1/object/public/' + t.fake.bucket + '/creator/' + t.creatorId + '/../x.jpg'],
      ['a non-uuid file name', t.fake.publicUrl('creator/' + t.creatorId + '/me.jpg')],
      ['a javascript: URL', 'javascript:alert(1)'],
      ['a data: URL', 'data:image/svg+xml,<svg onload=alert(1)>']
    ];
    for (const [name, url] of refused) {
      const r = await t.saveProfile(url);
      assert.ok([422].includes(r.status), name + ' -> ' + r.status);
    }
    const missing = await t.saveProfile(t.fake.publicUrl('creator/' + t.creatorId + '/' + crypto.randomUUID() + '.jpg'));
    assert.equal(missing.status, 422); assert.equal(missing.body.error.code, 'PHOTO_NOT_FOUND');
    assert.equal((await t.visitor.get('/api/feast/profile')).body.data.profile, null, 'nothing was published by the refused saves');
  } finally { await t.stop(); }
});

test('save and publish: the same stored profile is what the public reads, and visitors cannot change it', async () => {
  const t = await setup();
  try {
    const { grant, up } = await t.upload();
    const saved = await t.saveProfile(up.body.data.photo);
    assert.equal(saved.status, 200, saved.text);
    const pub = await t.visitor.get('/api/feast/profile');
    assert.equal(pub.status, 200);
    assert.deepEqual(pub.body.data.profile, saved.body.data.profile);
    assert.equal(pub.body.data.profile.photo, t.fake.publicUrl(grant.mediaKey));
    assert.match(pub.headers.get('content-type'), /^application\/json/);
    assert.equal(pub.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(pub.headers.get('cache-control'), 'no-store');
    // visitors and ordinary accounts cannot write it
    const before = pub.text;
    for (const who of [t.visitor, t.ordinary]) assert.ok([401, 403].includes((await t.saveProfile('', who)).status));
    assert.equal((await t.visitor.get('/api/feast/profile')).text, before);
    // the profile photo URL is public by design and serves the stored picture
    const img = await fetch(pub.body.data.profile.photo);
    assert.equal(img.status, 200); assert.equal(img.headers.get('content-type'), 'image/jpeg');
    // no credential anywhere in what the public can read
    assert.ok(!before.includes(t.fake.secretKey));
    t.noLeak();
  } finally { await t.stop(); }
});

test('hostile text in the profile is stored as data and returned as JSON, never as HTML', async () => {
  const t = await setup();
  try {
    const evil = '<img src=x onerror=alert(1)><script>alert(2)</script>';
    const r = await t.creator.put('/api/feast/profile', { profile: { name: evil.slice(0, 40), role: evil.slice(0, 100), intro: evil, philosophy: evil, why: evil, photo: '' } });
    assert.equal(r.status, 200, r.text);
    const pub = await t.visitor.get('/api/feast/profile');
    assert.match(pub.headers.get('content-type'), /^application\/json/);
    assert.equal(pub.body.data.profile.intro, evil, 'stored verbatim: output escaping is the page\'s job and is tested in the browser suite');
  } finally { await t.stop(); }
});

test('replacing and removing the photo deletes the old file; abandoned uploads are swept only when old enough', async () => {
  const t = await setup();
  try {
    const a = await t.upload(); assert.equal((await t.saveProfile(a.up.body.data.photo)).status, 200); await t.drain();
    assert.deepEqual(t.fake.paths(), [a.grant.mediaKey]);

    const b = await t.upload(); assert.equal((await t.saveProfile(b.up.body.data.photo)).status, 200); await t.drain();
    assert.deepEqual(t.fake.paths(), [b.grant.mediaKey], 'the replaced picture is gone, the new one stays');

    // saving text only never touches the photo
    assert.equal((await t.saveProfile(b.up.body.data.photo)).status, 200); await t.drain();
    assert.deepEqual(t.fake.paths(), [b.grant.mediaKey]);

    // an upload that is never saved survives a fresh save (it may still be in use) ...
    const c = await t.upload(); await t.saveProfile(b.up.body.data.photo); await t.drain();
    assert.ok(t.fake.has(c.grant.mediaKey), 'a just-uploaded photo is not swept');
    // ... and is swept once it is clearly abandoned
    t.fake.ageObject(c.grant.mediaKey, SIZE + 60e3);
    await t.saveProfile(b.up.body.data.photo); await t.drain();
    assert.deepEqual(t.fake.paths(), [b.grant.mediaKey]);

    // files that do not look like our uploads are never touched
    t.fake.state.objects.set(t.fake.bucket + '/creator/' + t.creatorId + '/notes.txt', { body: Buffer.from('x'), type: 'image/jpeg', createdAt: 0 });
    await t.saveProfile(b.up.body.data.photo); await t.drain();
    assert.ok(t.fake.has('creator/' + t.creatorId + '/notes.txt'));
    t.fake.state.objects.delete(t.fake.bucket + '/creator/' + t.creatorId + '/notes.txt');

    // removing the photo removes the file
    const gone = await t.saveProfile(''); assert.equal(gone.status, 200); await t.drain();
    assert.deepEqual(t.fake.paths(), []);
    assert.equal((await t.visitor.get('/api/feast/profile')).body.data.profile.photo, '');
    t.noLeak();
  } finally { await t.stop(); }
});

test('a failing cleanup never fails the save, is logged without detail, and is retried by the next save', async () => {
  const t = await setup();
  try {
    const a = await t.upload(); await t.saveProfile(a.up.body.data.photo); await t.drain();
    const b = await t.upload();
    t.fake.failWhen(c => (c.method === 'DELETE' || c.kind === 'list') ? 500 : 0);
    const r = await t.saveProfile(b.up.body.data.photo);
    assert.equal(r.status, 200, 'the save succeeded although cleanup could not');
    await t.drain();
    assert.ok(t.fake.has(a.grant.mediaKey), 'the old file is still there because deletion failed');
    assert.ok(t.app.logs.some(l => /Storage cleanup-old: Storage delete failed \(HTTP 500\)/.test(l)));
    assert.ok(t.app.logs.some(l => /Storage cleanup-sweep: Storage list failed \(HTTP 500\)/.test(l)));
    assert.equal((await t.visitor.get('/api/feast/profile')).body.data.profile.photo, t.fake.publicUrl(b.grant.mediaKey));
    t.fake.failWhen(null);
    t.fake.ageObject(a.grant.mediaKey, SIZE + 60e3);
    await t.saveProfile(b.up.body.data.photo); await t.drain();
    assert.deepEqual(t.fake.paths(), [b.grant.mediaKey], 'the next save swept the leftover');
    t.noLeak();
  } finally { await t.stop(); }
});

test('legacy profile rows keep saving: an unchanged old photo value is accepted, a changed one is not', async () => {
  const t = await setup();
  try {
    const legacy = 'https://example.com/old-photo.jpg';
    await t.app.db.run('INSERT INTO feast_creator_profiles(creator_id,content_json,updated_at) VALUES(?,?,?)', [t.creatorId, JSON.stringify({ name: 'Lokesh B', role: '', intro: '', philosophy: '', why: '', photo: legacy }), Date.now()]);
    assert.equal((await t.saveProfile(legacy)).status, 200, 'unchanged value passes');
    assert.equal((await t.saveProfile('https://example.com/other.jpg')).status, 422);
    assert.equal((await t.saveProfile('')).status, 200, 'it can be removed');
    assert.equal((await t.saveProfile(legacy)).status, 422, 'and cannot come back');
  } finally { await t.stop(); }
});

test('rate limits stop upload floods and grant farming', async () => {
  const t = await setup();
  try {
    const g = [];
    for (let i = 0; i < 10; i++) g.push((await t.creator.post('/api/feast/media/grants', { action: 'upload' })).body.data.grant);
    for (const x of g) assert.equal((await t.creator.post('/api/feast/media/upload', { token: x.token, mediaKey: x.mediaKey, contentType: 'image/jpeg', imageBase64: GOOD.toString('base64') })).status, 200);
    const extra = (await t.creator.post('/api/feast/media/grants', { action: 'upload' })).body.data.grant;
    const eleventh = await t.creator.post('/api/feast/media/upload', { token: extra.token, mediaKey: extra.mediaKey, contentType: 'image/jpeg', imageBase64: GOOD.toString('base64') });
    assert.equal(eleventh.status, 429); assert.ok(eleventh.headers.get('retry-after'));
    assert.equal(t.fake.count(), 10);
    let grants = 11, last;
    do { last = await t.creator.post('/api/feast/media/grants', { action: 'upload' }); grants++; } while (last.status === 201 && grants < 60);
    assert.equal(last.status, 429);
    assert.ok(grants <= 32, 'grants are limited to 30 an hour (' + grants + ' tried)');
  } finally { await t.stop(); }
});

test('selftest proves upload, public read and delete, leaves nothing behind, and explains failures without secrets', async () => {
  const t = await setup();
  try {
    const ok = await t.creator.post('/api/feast/media/selftest', {});
    assert.equal(ok.status, 200, ok.text);
    assert.equal(ok.body.data.ok, true);
    assert.equal(ok.body.data.keyKind, 'secret');
    assert.deepEqual(ok.body.data.steps.map(s => s.step + ':' + s.ok), ['upload:true', 'public-read:true', 'delete:true']);
    assert.equal(t.fake.count(), 0);

    t.fake.setPrivate(true);                           // bucket not public: read fails, the test file must still be removed
    const priv = await t.creator.post('/api/feast/media/selftest', {});
    assert.equal(priv.body.data.ok, false);
    assert.deepEqual(priv.body.data.steps.map(s => s.step + ':' + s.ok), ['upload:true', 'public-read:false', 'delete:true']);
    assert.equal(t.fake.count(), 0);
    t.fake.setPrivate(false);

    t.fake.state.failNext.push(401);                   // credential refused
    const refused = await t.creator.post('/api/feast/media/selftest', {});
    assert.equal(refused.body.data.ok, false);
    assert.deepEqual(refused.body.data.steps, [{ step: 'upload', ok: false, status: 401 }]);
    t.texts.push(ok.text, priv.text, refused.text);
    t.noLeak();
    assert.equal((await t.creator.post('/api/feast/media/selftest', {})).status, 200);
    assert.equal((await t.creator.post('/api/feast/media/selftest', {})).status, 200);
    assert.equal((await t.creator.post('/api/feast/media/selftest', {})).status, 429, 'five a hour');
  } finally { await t.stop(); }
});

test('request size limits: an oversized upload body is refused and never reaches Storage', async () => {
  const t = await setup();
  try {
    const g = (await t.creator.post('/api/feast/media/grants', { action: 'upload' })).body.data.grant;
    let outcome;
    // The server answers 413 and may close the connection while the client is still sending, so a dropped connection is a refusal too.
    try { outcome = (await t.creator.post('/api/feast/media/upload', { token: g.token, mediaKey: g.mediaKey, contentType: 'image/jpeg', imageBase64: 'A'.repeat(3.5 * 1024 * 1024) })).status; }
    catch { outcome = 'connection closed'; }
    assert.ok(outcome === 413 || outcome === 'connection closed', String(outcome));
    assert.equal(t.fake.count(), 0);
    const near = await t.creator.post('/api/feast/media/upload', { token: g.token, mediaKey: g.mediaKey, contentType: 'image/jpeg', imageBase64: GOOD.toString('base64') });
    assert.equal(near.status, 200, 'the grant was not spent by the refused request');
  } finally { await t.stop(); }
});
