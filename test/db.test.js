'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http'), fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const { openDb } = require('../src/db');
const { loadConfig } = require('../src/config');
const { start, account } = require('./helpers');

// Local stand-in for Turso: speaks the Hrana v2 pipeline "batch" request, backed by node:sqlite.
// It checks the adapter's wire format and transaction conditions. It is not the real Turso service.
async function fakeTurso() {
  const { DatabaseSync } = require('node:sqlite'), raw = new DatabaseSync(':memory:');
  const enc = v => v === null ? { type: 'null' } : typeof v === 'number' ? { type: Number.isInteger(v) ? 'integer' : 'float', value: Number.isInteger(v) ? String(v) : v } : { type: 'text', value: v };
  const server = http.createServer((req, res) => {
    let body = ''; req.on('data', d => body += d); req.on('end', () => {
      if (req.url !== '/v2/pipeline' || req.headers.authorization !== 'Bearer test-token') { res.writeHead(401); return res.end(); }
      const results = [], errors = [];
      const met = c => !c || (c.type === 'ok' ? !!results[c.step] : !met(c.cond));
      for (const step of JSON.parse(body).requests[0].batch.steps) {
        if (!met(step.condition)) { results.push(null); errors.push(null); continue; }
        try {
          const stmt = raw.prepare(step.stmt.sql), rows = stmt.all(...step.stmt.args.map(a => a.type === 'null' ? null : a.type === 'integer' ? Number(a.value) : a.value));
          const cols = stmt.columns().map(c => ({ name: c.name }));
          results.push({ cols, rows: rows.map(r => cols.map(c => enc(r[c.name]))) }); errors.push(null);
        } catch (e) { results.push(null); errors.push({ message: e.message }); }
      }
      res.end(JSON.stringify({ results: [{ type: 'ok', response: { type: 'batch', result: { step_results: results, step_errors: errors } } }] }));
    });
  });
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  return { url: `http://127.0.0.1:${server.address().port}`, close: () => { server.closeAllConnections(); server.close(); } };
}
async function contract(db) {
  const ins = ['INSERT INTO users(id,email,username,password_hash,password_changed_at,created_at,updated_at) VALUES(?,?,?,?,1,1,1)', ['u1', 'a@b.co', 'a', 'h']];
  await db.tx([ins]);
  await assert.rejects(db.tx([['INSERT INTO profiles(user_id,full_name) VALUES(?,?)', ['u1', 'A']], ins]), /UNIQUE/);
  assert.equal((await db.get('SELECT COUNT(*) AS n FROM profiles')).n, 0, 'failed transaction rolls back');
  await assert.rejects(db.run('INSERT INTO profiles(user_id,full_name) VALUES(?,?)', ['missing', 'x']), /FOREIGN KEY/);
  await db.run('INSERT INTO profiles(user_id,full_name) VALUES(?,?)', ['u1', "O'Brien; DROP TABLE users"]);
  assert.equal((await db.get('SELECT full_name, NULL AS z FROM profiles')).full_name, "O'Brien; DROP TABLE users");
  await db.run('DELETE FROM users WHERE id=?', ['u1']);
  assert.equal((await db.get('SELECT COUNT(*) AS n FROM profiles')).n, 0, 'cascade');
  await assert.rejects(db.run('SELECT * FROM nope'));
}
test('SQLite: schema, transactions, foreign keys, errors', async () => {
  const db = await openDb(loadConfig({ SQLITE_PATH: ':memory:' })); await contract(db); await db.close();
});
test('migrations are idempotent and data persists across restarts', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'loki-db-')), cfg = loadConfig({ SQLITE_PATH: path.join(dir, 'a.db') });
  let db = await openDb(cfg); await db.run("INSERT INTO rate_limits VALUES('k',1,2)"); await db.close();
  db = await openDb(cfg); assert.equal((await db.get('SELECT COUNT(*) AS n FROM rate_limits')).n, 1); await db.close(); fs.rmSync(dir, { recursive: true });
});
test('Creator role migration defaults users and enforces a single Creator', async () => {
  const db = await openDb(loadConfig({ SQLITE_PATH: ':memory:' }));
  try {
    assert.equal((await db.get('SELECT MAX(version) AS v FROM schema_migrations')).v, 5);

    const insert = (id, role) => db.run(
      'INSERT INTO users(id,email,username,password_hash,role,password_changed_at,created_at,updated_at) VALUES(?,?,?,?,?,1,1,1)',
      [id, id + '@example.test', id, 'test-hash', role]
    );

    await db.run(
      'INSERT INTO users(id,email,username,password_hash,password_changed_at,created_at,updated_at) VALUES(?,?,?,?,1,1,1)',
      ['ordinary', 'ordinary@example.test', 'ordinary', 'test-hash']
    );
    assert.equal((await db.get('SELECT role FROM users WHERE id=?', ['ordinary'])).role, 'user');

    await insert('creator-one', 'creator');
    assert.equal((await db.get('SELECT role FROM users WHERE id=?', ['creator-one'])).role, 'creator');

    await assert.rejects(insert('creator-two', 'creator'), /UNIQUE/);
    await assert.rejects(insert('invalid-role', 'admin'), /CHECK/);
  } finally {
    await db.close();
  }
});

test('Turso adapter passes the same contract against a protocol stand-in', async () => {
  const fake = await fakeTurso(), db = await openDb({ dbDriver: 'turso', tursoUrl: fake.url, tursoToken: 'test-token' });
  await contract(db);
  const s = await start({ db }), c = s.client();
  assert.equal((await c.post('/api/auth/register', account())).status, 201);
  assert.equal((await c.post('/api/demo/start')).status, 201);
  assert.equal((await c.get('/api/activity/verify')).body.data.valid, true);
  await s.stop(); fake.close();
});
test('Turso failure fails safely with no local fallback', async () => {
  await assert.rejects(openDb({ dbDriver: 'turso', tursoUrl: 'http://127.0.0.1:1', tursoToken: 'x', sqlitePath: ':memory:' }));
});
test('production configuration is validated without echoing values', () => {
  assert.throws(() => loadConfig({ NODE_ENV: 'production', APP_SECRET: 'shortsecretvalue' }), e => /APP_SECRET/.test(e.message) && !e.message.includes('shortsecretvalue'));
  assert.throws(() => loadConfig({ NODE_ENV: 'production', APP_SECRET: 'x'.repeat(40), DB_DRIVER: 'sqlite', BASE_URL: 'https://a.test' }), /turso/);
  assert.ok(loadConfig({ NODE_ENV: 'production', APP_SECRET: 'x'.repeat(40), TURSO_URL: 'libsql://d.turso.io', TURSO_TOKEN: 't', RENDER_EXTERNAL_URL: 'https://a.onrender.com' }));
});

test('Supabase Storage accepts the new secret key name and the legacy service-role name, and validates both', () => {
  const jwt = role => ['{"alg":"HS256","typ":"JWT"}', JSON.stringify({ role, iss: 'supabase' })].map(x => Buffer.from(x).toString('base64url')).join('.') + '.c2lnbmF0dXJlLXRlc3Qtb25seQ';
  const base = { SUPABASE_URL: 'https://uvlmlbowspuacfwohaci.supabase.co' };
  const newer = loadConfig({ ...base, SUPABASE_SECRET_KEY: 'sb_secret_TEST_ONLY_not_a_real_key' });
  assert.equal(newer.supabaseKey, 'sb_secret_TEST_ONLY_not_a_real_key');
  assert.equal(newer.supabaseBucket, 'loki-feast-creator');
  const legacyJwt = jwt('service_role');
  assert.equal(loadConfig({ ...base, SUPABASE_SERVICE_ROLE_KEY: legacyJwt }).supabaseKey, legacyJwt);
  // the new name wins when both are set
  assert.equal(loadConfig({ ...base, SUPABASE_SECRET_KEY: 'sb_secret_TEST_ONLY_not_a_real_key', SUPABASE_SERVICE_ROLE_KEY: legacyJwt }).supabaseKey, 'sb_secret_TEST_ONLY_not_a_real_key');
  assert.equal(loadConfig({ ...base, SUPABASE_SECRET_KEY: 'sb_secret_TEST_ONLY_not_a_real_key', SUPABASE_BUCKET: 'my-bucket' }).supabaseBucket, 'my-bucket');
  assert.throws(() => loadConfig({ ...base }), /SUPABASE_SECRET_KEY/);
  assert.throws(() => loadConfig({ SUPABASE_SECRET_KEY: 'sb_secret_TEST_ONLY_not_a_real_key' }), /configured together/);
});

test('an unusable Supabase credential is refused at start-up and never echoed', () => {
  const jwt = role => ['{"alg":"HS256"}', JSON.stringify({ role })].map(x => Buffer.from(x).toString('base64url')).join('.') + '.c2lnbmF0dXJlLXRlc3Qtb25seQ';
  const base = { SUPABASE_URL: 'https://uvlmlbowspuacfwohaci.supabase.co' };
  const bad = {
    publishable: 'sb_publishable_TEST_ONLY_not_a_real_key',
    anon: jwt('anon'),
    authenticated: jwt('authenticated'),
    typo: 'not-a-supabase-key-at-all',
    truncated: 'sb_secret_x'
  };
  for (const [name, value] of Object.entries(bad)) {
    assert.throws(() => loadConfig({ ...base, SUPABASE_SECRET_KEY: value }), e => /SUPABASE_SECRET_KEY cannot be used/.test(e.message) && !e.message.includes(value), name);
  }
  assert.throws(() => loadConfig({ ...base, SUPABASE_SECRET_KEY: 'sb_secret_TEST_ONLY_not_a_real_key', SUPABASE_BUCKET: '../x' }), /SUPABASE_BUCKET/);
  assert.throws(() => loadConfig({ SUPABASE_URL: 'http://uvlmlbowspuacfwohaci.supabase.co', SUPABASE_SECRET_KEY: 'sb_secret_TEST_ONLY_not_a_real_key' }), /HTTPS/);
});

test('BASE_URL accepts only a clean HTTP(S) origin', () => {
  for (const value of [
    'https://user:pass@example.com',
    'https://example.com/path',
    'https://example.com?next=/',
    'https://example.com#fragment',
    'ftp://example.com'
  ]) {
    assert.throws(
      () => loadConfig({ BASE_URL: value }),
      /BASE_URL/
    );
  }

  assert.ok(loadConfig({ BASE_URL: 'http://localhost:3000' }));
});

test('trusted origins reject paths, wildcards and non-HTTPS external origins', () => {
  for (const value of [
    'https://example.com/path',
    'https://*.example.com',
    'http://example.com'
  ]) {
    assert.throws(
      () => loadConfig({ TRUSTED_ORIGINS: value }),
      /TRUSTED_ORIGINS/
    );
  }

  // Invalid entries must not stop validation of later entries.
  assert.throws(
    () => loadConfig({
      TRUSTED_ORIGINS: 'https://bad.example/path,https://loki-feast.netlify.app,http://also-bad.example'
    }),
    e => (e.message.match(/TRUSTED_ORIGINS/g) || []).length === 2
  );

  const cfg = loadConfig({
    TRUSTED_ORIGINS: 'https://loki-feast.netlify.app'
  });
  assert.ok(cfg.trustedOrigins.includes('https://loki-feast.netlify.app'));
});
test('Feast migration creates Creator-owned content tables with constraints', async () => {
  const db = await openDb(loadConfig({ SQLITE_PATH: ':memory:' }));
  try {
    assert.equal(
      (await db.get('SELECT MAX(version) AS v FROM schema_migrations')).v,
      5
    );

    await db.run(
      `INSERT INTO users(id,email,username,password_hash,role,password_changed_at,created_at,updated_at)
       VALUES(?,?,?,?,?,1,1,1)`,
      ['feast-creator', 'feast@example.test', 'feastcreator', 'test-hash', 'creator']
    );

    const recipe = {
      id: 'masala-dosa',
      title: 'Masala Dosa',
      ings: [{ name: 'Rice', amount: '2 cups' }],
      steps: ['Prepare batter', 'Cook dosa'],
      story: { memory: 'Family breakfast' }
    };

    await db.run(
      `INSERT INTO feast_recipes(id,creator_id,content_json,status,created_at,updated_at)
       VALUES(?,?,?,?,1,1)`,
      ['masala-dosa', 'feast-creator', JSON.stringify(recipe), 'published']
    );

    const saved = await db.get(
      'SELECT content_json,status FROM feast_recipes WHERE id=?',
      ['masala-dosa']
    );

    assert.deepEqual(JSON.parse(saved.content_json), recipe);
    assert.equal(saved.status, 'published');

    await assert.rejects(
      db.run(
        `INSERT INTO feast_recipes(id,creator_id,content_json,created_at,updated_at)
         VALUES(?,?,?,?,1)`,
        ['invalid', 'missing-creator', '{}', 1]
      ),
      /FOREIGN KEY/
    );

    await db.run(
      `INSERT INTO feast_collections(id,creator_id,content_json,status,created_at,updated_at)
       VALUES(?,?,?,?,1,1)`,
      ['family-favourites', 'feast-creator', '{"name":"Family Favourites","ids":["masala-dosa"]}', 'published']
    );

    // Database-level validation of collection-to-recipe references.
    await db.run(
      'INSERT INTO users(id,email,username,password_hash,password_changed_at,created_at,updated_at) VALUES(?,?,?,?,1,1,1)',
      ['other-user', 'other@example.test', 'otheruser', 'test-hash']
    );

    await db.run(
      "INSERT INTO feast_recipes(id,creator_id,content_json,status,created_at,updated_at) VALUES(?,?,?,'draft',1,1)",
      ['draft-recipe', 'feast-creator', JSON.stringify({ id: 'draft-recipe' })]
    );

    await db.run(
      "INSERT INTO feast_recipes(id,creator_id,content_json,status,created_at,updated_at) VALUES(?,?,?,'published',1,1)",
      ['foreign-recipe', 'other-user', JSON.stringify({ id: 'foreign-recipe' })]
    );

    for (const [collectionId, recipeId] of [
      ['missing-ref', 'not-here'],
      ['foreign-ref', 'foreign-recipe'],
      ['draft-ref', 'draft-recipe']
    ]) {
      await assert.rejects(
        db.run(
          "INSERT INTO feast_collections(id,creator_id,content_json,status,created_at,updated_at) VALUES(?,?,?,'published',1,1)",
          [collectionId, 'feast-creator', JSON.stringify({ ids: [recipeId] })]
        ),
        /FEAST_COLLECTION_RECIPE_INVALID/
      );
    }

    await db.run(
      "INSERT INTO feast_collections(id,creator_id,content_json,status,created_at,updated_at) VALUES(?,?,?,'draft',1,1)",
      ['draft-collection', 'feast-creator', '{"ids":["draft-recipe"]}']
    );

    await assert.rejects(
      db.run("UPDATE feast_collections SET status='published' WHERE id='draft-collection'"),
      /FEAST_COLLECTION_RECIPE_INVALID/
    );

    await assert.rejects(
      db.run("UPDATE feast_recipes SET status='draft' WHERE id='masala-dosa'"),
      /FEAST_RECIPE_IN_PUBLISHED_COLLECTION/
    );

    await assert.rejects(
      db.run("DELETE FROM feast_recipes WHERE id='masala-dosa'"),
      /FEAST_RECIPE_IN_USE/
    );

    // Removing references allows the recipe to be demoted and deleted.
    await db.run(
      `UPDATE feast_collections SET content_json='{"ids":[]}' WHERE id='family-favourites'`
    );
    await db.run("UPDATE feast_recipes SET status='draft' WHERE id='masala-dosa'");
    await db.run("DELETE FROM feast_recipes WHERE id='masala-dosa'");

    await db.run("DELETE FROM feast_collections WHERE id='draft-collection'");
    await db.run("DELETE FROM feast_recipes WHERE id='draft-recipe'");

    await db.run(
      'INSERT INTO feast_creator_profiles(creator_id,content_json,updated_at) VALUES(?,?,1)',
      ['feast-creator', '{"name":"LOKESH"}']
    );

    await assert.rejects(
      db.run(
        'INSERT INTO feast_creator_profiles(creator_id,content_json,updated_at) VALUES(?,?,1)',
        ['feast-creator', '{"name":"Another"}']
      ),
      /UNIQUE/
    );

    // Media grants enforce Creator ownership, allowed actions and size limits.
  const grant = {
    token_hash: 'grant-hash-1',
    creator_id: 'feast-creator',
    action: 'upload',
    media_key: 'creator/feast-creator/test.jpg',
    content_type: 'image/jpeg',
    max_bytes: 2097152,
    created_at: 100,
    expires_at: 200,
    consumed_at: null
  };
  await db.run(
    `INSERT INTO feast_media_grants
     (token_hash,creator_id,action,media_key,content_type,max_bytes,created_at,expires_at,consumed_at)
     VALUES(?,?,?,?,?,?,?,?,?)`,
    Object.values(grant)
  );
  assert.equal(
    (await db.get('SELECT creator_id,action,max_bytes FROM feast_media_grants WHERE token_hash=?', ['grant-hash-1'])).action,
    'upload'
  );
  await assert.rejects(
    db.run(
      `INSERT INTO feast_media_grants
       (token_hash,creator_id,action,media_key,content_type,max_bytes,created_at,expires_at)
       VALUES(?,?,?,?,?,?,?,?)`,
      ['grant-hash-2','feast-creator','admin','creator/feast-creator/x.jpg','image/jpeg',100,100,200]
    ),
    /CHECK constraint/
  );
  await assert.rejects(
    db.run(
      `INSERT INTO feast_media_grants
       (token_hash,creator_id,action,media_key,content_type,max_bytes,created_at,expires_at)
       VALUES(?,?,?,?,?,?,?,?)`,
      ['grant-hash-3','feast-creator','upload','creator/feast-creator/x.png','image/png',100,100,200]
    ),
    /CHECK constraint/
  );
  await assert.rejects(
    db.run(
      `INSERT INTO feast_media_grants
       (token_hash,creator_id,action,media_key,content_type,max_bytes,created_at,expires_at)
       VALUES(?,?,?,?,?,?,?,?)`,
      ['grant-hash-4','feast-creator','upload','creator/feast-creator/x.jpg','image/jpeg',2097153,100,200]
    ),
    /CHECK constraint/
  );
  await assert.rejects(
    db.run(
      `INSERT INTO feast_media_grants
       (token_hash,creator_id,action,media_key,content_type,max_bytes,created_at,expires_at)
       VALUES(?,?,?,?,?,?,?,?)`,
      ['grant-hash-5','missing-creator','upload','creator/missing-creator/x.jpg','image/jpeg',100,100,200]
    ),
    /FOREIGN KEY/
  );
  await db.run('DELETE FROM feast_media_grants WHERE token_hash=?', ['grant-hash-1']);

  // Creator deletion cascades through published Feast content.
    await db.run(
      `INSERT INTO feast_recipes(id,creator_id,content_json,status,created_at,updated_at)
       VALUES(?,?,?,?,1,1)`,
      ['cascade-recipe', 'feast-creator', JSON.stringify({ id: 'cascade-recipe' }), 'published']
    );
    await db.run(
      `INSERT INTO feast_collections(id,creator_id,content_json,status,created_at,updated_at)
       VALUES(?,?,?,?,1,1)`,
      ['cascade-collection', 'feast-creator', JSON.stringify({ ids: ['cascade-recipe'] }), 'published']
    );

    await db.run('DELETE FROM users WHERE id=?', ['feast-creator']);
    await db.run('DELETE FROM users WHERE id=?', ['other-user']);

    assert.equal((await db.get('SELECT COUNT(*) AS n FROM feast_recipes')).n, 0);
    assert.equal((await db.get('SELECT COUNT(*) AS n FROM feast_collections')).n, 0);
    assert.equal((await db.get('SELECT COUNT(*) AS n FROM feast_creator_profiles')).n, 0);
  } finally {
    await db.close();
  }
});
