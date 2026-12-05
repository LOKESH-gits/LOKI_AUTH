'use strict';
const crypto = require('node:crypto');
const S = require('./security');
const { HttpError, validate, norm, str } = require('./validation');
const { HOUR } = require('./services');
const Feast = require('./feast');
const { createStorage, StorageError, KEY_RE } = require('./storage');
const { inspectJpeg } = require('./jpeg');
const SELFTEST_JPEG = require('./selftest-image');

const MAX_PHOTO_BYTES = 2 * 1024 * 1024;          // matches feast_media_grants.max_bytes (CHECK <= 2097152) and the browser's re-encode target
const ORPHAN_MIN_AGE_MS = 10 * 60 * 1000;          // an uploaded-but-not-yet-saved photo is never swept before this age

function createRoutes({ db, cfg, svc, mail, logger = console }) {
  // Durable image storage (Supabase). Null when it is not configured; every media route then answers 503 instead of failing half way.
  const storage = cfg.supabaseUrl && cfg.supabaseKey ? createStorage({ url: cfg.supabaseUrl, key: cfg.supabaseKey, bucket: cfg.supabaseBucket }) : null;
  const logStorage = (what, e) => logger.error('Storage ' + what + ': ' + (e instanceof StorageError ? e.message : 'unexpected error')); // status only: never bodies, keys or URLs
  const routes = [];
  const add = (method, path, handler, opts = {}) => routes.push({ method, parts: path.split('/'), handler, ...opts });
  const ok = (message, data = {}, status = 200) => ({ status, body: { success: true, message, data } });
  let dummyHash; const dummy = () => (dummyHash ||= S.hashPassword(S.randomToken()));

  async function publicUser(id) {
    const u = await db.get(`SELECT u.*, p.full_name, p.bio, p.location, f.theme, f.login_alerts, d.expires_at AS demo_expires
      FROM users u JOIN profiles p ON p.user_id=u.id JOIN user_preferences f ON f.user_id=u.id
      LEFT JOIN demo_accounts d ON d.user_id=u.id WHERE u.id=?`, [id]);
    return { fullName: u.full_name, username: u.username, email: u.email, bio: u.bio, location: u.location,
      emailVerified: !!u.email_verified_at, createdAt: u.created_at, passwordChangedAt: u.password_changed_at,
      isDemo: !!u.is_demo, demoExpiresAt: u.demo_expires || null, twoFactor: !!u.totp_secret,
      preferences: { theme: u.theme, loginAlerts: !!u.login_alerts } };
  }
  const notDemo = user => { if (user.is_demo) throw new HttpError(403, 'DEMO_RESTRICTED', 'This action is disabled for temporary demo accounts.'); };
  async function reauth(ctx, password) {
    await svc.rateLimit('reauth', ctx.user.id, 8, 15 * 60e3);
    if (!await S.verifyPassword(str(password).slice(0, 128), ctx.user.password_hash))
      throw new HttpError(403, 'REAUTH_FAILED', 'Password confirmation failed.', { currentPassword: 'Incorrect password.' });
  }
  async function issueToken(table, userId, ttl) {
    const token = S.randomToken();
    await db.tx([[`DELETE FROM ${table} WHERE user_id=?`, [userId]],
      [`INSERT INTO ${table}(token_hash,user_id,expires_at) VALUES(?,?,?)`, [S.sha256(token), userId, Date.now() + ttl]]]);
    return token; // goes only into the email; the link keeps it in the URL fragment so servers never log it
  }
  async function sendVerification(userId, email) {
    if (!mail.configured) return false;
    const token = await issueToken('email_verification_tokens', userId, 24 * HOUR);
    return mail.send(email, 'Verify your LOKI_AUTH email', `Verify your email (valid 24 hours):\n${cfg.baseUrl}/verify-email#token=${token}`);
  }
  async function taken(email, username, selfId = '') {
    const rows = await db.all('SELECT email, username FROM users WHERE (email=? OR username=?) AND id<>?', [email, username, selfId]);
    const f = {};
    if (rows.some(r => r.email === email)) f.email = 'An account already uses this email.';
    if (rows.some(r => r.username === username)) f.username = 'That username is taken.';
    return Object.keys(f).length ? new HttpError(409, 'CONFLICT', 'Account details already in use.', f) : null;
  }

  add('GET', '/api/health', async () => { await db.get('SELECT 1 AS ok'); return ok('Healthy.', { status: 'ok' }); });
  add('GET', '/api/config', async () => ok('Public configuration.', { emailConfigured: mail.configured, devOutbox: mail.provider === 'file', demoTtlMs: cfg.demoTtlMs }));

  add('POST', '/api/auth/register', async ctx => {
    await svc.rateLimit('register', ctx.ip, 5, HOUR);
    const v = validate(ctx.body, ['fullName', 'username', 'email', 'password']);
    if (ctx.body.confirmPassword !== v.password) throw new HttpError(422, 'VALIDATION', 'Please fix the highlighted fields.', { confirmPassword: 'Passwords do not match.' });
    if (ctx.body.acceptTerms !== true) throw new HttpError(422, 'VALIDATION', 'Please fix the highlighted fields.', { acceptTerms: 'You must accept the terms.' });
    const dup = await taken(v.email, v.username); if (dup) throw dup;
    const id = crypto.randomUUID(), t = Date.now(), session = svc.newSession(id, ctx.device, false);
    try {
      await db.tx([
        ['INSERT INTO users(id,email,username,password_hash,password_changed_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?)', [id, v.email, v.username, await S.hashPassword(v.password), t, t, t]],
        ['INSERT INTO profiles(user_id,full_name) VALUES(?,?)', [id, v.fullName]],
        ['INSERT INTO user_preferences(user_id) VALUES(?)', [id]], session.stmt]);
    } catch (e) { if (/UNIQUE/i.test(e.message)) throw (await taken(v.email, v.username)) || e; throw e; }
    ctx.setSession(session, false);
    await svc.log(id, 'registration', ctx.device);
    const sent = await sendVerification(id, v.email);
    return ok(sent ? 'Account created. A verification email was sent.' : 'Account created. No verification email was sent' + (mail.configured ? ' (delivery failed; try resending).' : ' because email is not configured.'),
      { user: await publicUser(id), emailSent: sent }, 201);
  });

  add('POST', '/api/auth/login', async ctx => {
    await svc.rateLimit('login-ip', ctx.ip, 30, 15 * 60e3);
    const id = norm(ctx.body.identifier).slice(0, 254), password = str(ctx.body.password).slice(0, 128);
    await svc.rateLimit('login-id', `${ctx.ip}|${id}`, 6, 15 * 60e3);
    const u = await db.get('SELECT * FROM users WHERE (email=? OR username=?) AND is_demo=0', [id, id]);
    const good = await S.verifyPassword(password, u ? u.password_hash : await dummy());
    const fail = new HttpError(401, 'INVALID_CREDENTIALS', 'Invalid email/username or password.');
    if (!u || !good) { if (u) await svc.log(u.id, 'login_failed', ctx.device); throw fail; }
    if (u.totp_secret) {
      const code = str(ctx.body.code).replace(/\s/g, '').toUpperCase();
      if (!code) throw new HttpError(401, 'MFA_REQUIRED', 'Enter your authenticator or recovery code.');
      await svc.rateLimit('mfa', u.id, 8, 15 * 60e3);
      const step = S.checkTotp(S.unseal(cfg.appSecret, u.totp_secret), code, u.totp_last_step);
      const claimed = step
        ? await db.get('UPDATE users SET totp_last_step=? WHERE id=? AND totp_last_step<? RETURNING id', [step, u.id, step])
        : await db.get('DELETE FROM recovery_codes WHERE user_id=? AND code_hash=? RETURNING user_id', [u.id, S.sha256(code)]);
      if (!claimed) { await svc.log(u.id, 'login_failed', ctx.device); throw new HttpError(401, 'MFA_INVALID', 'That code is not valid.'); }
    }
    const remember = ctx.body.remember === true, session = svc.newSession(u.id, ctx.device, remember);
    // Session fixation defence: drop any session presented with this request, always mint a new token.
    await db.tx([['DELETE FROM sessions WHERE token_hash=?', [S.sha256(ctx.token || '')]], session.stmt]);
    ctx.setSession(session, remember);
    await svc.log(u.id, 'login', ctx.device);
    return ok('Signed in.', { user: await publicUser(u.id) });
  });

  add('POST', '/api/auth/logout', async ctx => {
    await db.run('DELETE FROM sessions WHERE id=?', [ctx.user.session_id]);
    await svc.log(ctx.user.id, 'logout', ctx.device); ctx.clearSession();
    return ok('Signed out.');
  }, { auth: true });

  add('GET', '/api/auth/me', async ctx => ok('Current user.', { user: await publicUser(ctx.user.id),
    session: { expiresAt: ctx.user.session_expires, remember: !!ctx.user.remember } }), { auth: true });

  add('POST', '/api/auth/forgot-password', async ctx => {
    await svc.rateLimit('forgot-ip', ctx.ip, 5, HOUR);
    const { email } = validate(ctx.body, ['email']);
    if (!mail.configured) return ok('Email delivery is not configured on this server, so no reset email can be sent.', { emailConfigured: false });
    // Not awaited: response time and content are the same whether or not the account exists.
    ctx.background((async () => {
      const u = await db.get('SELECT id FROM users WHERE email=? AND is_demo=0', [email]);
      if (!u) return;
      const token = await issueToken('password_reset_tokens', u.id, 30 * 60e3);
      await mail.send(email, 'Reset your LOKI_AUTH password', `Reset your password (valid 30 minutes):\n${cfg.baseUrl}/reset-password#token=${token}`);
    })());
    return ok('If an account exists for that address, a reset link will be sent.', { emailConfigured: true });
  });

  add('POST', '/api/auth/reset-password', async ctx => {
    await svc.rateLimit('reset-ip', ctx.ip, 10, HOUR);
    const { password } = validate(ctx.body, ['password']);
    if (ctx.body.confirmPassword !== password) throw new HttpError(422, 'VALIDATION', 'Passwords do not match.', { confirmPassword: 'Passwords do not match.' });
    const h = S.sha256(str(ctx.body.token)), t = Date.now(), passwordHash = await S.hashPassword(password);
    const owner = '(SELECT user_id FROM password_reset_tokens WHERE token_hash=? AND used_at IS NULL AND expires_at>?)';
    const [updated] = await db.tx([
      [`UPDATE users SET password_hash=?, password_changed_at=?, updated_at=? WHERE id=${owner} RETURNING id`, [passwordHash, t, t, h, t]],
      [`DELETE FROM sessions WHERE user_id=${owner}`, [h, t]],
      ['UPDATE password_reset_tokens SET used_at=? WHERE token_hash=? AND used_at IS NULL', [t, h]]]);
    if (!updated.length) throw new HttpError(400, 'INVALID_TOKEN', 'This reset link is invalid, expired or already used.');
    await svc.log(updated[0].id, 'password_reset', ctx.device); ctx.clearSession();
    return ok('Password updated. All sessions were signed out.');
  });

  add('POST', '/api/auth/verify-email', async ctx => {
    await svc.rateLimit('verify-ip', ctx.ip, 20, HOUR);
    const h = S.sha256(str(ctx.body.token)), t = Date.now();
    const [updated] = await db.tx([
      [`UPDATE users SET email_verified_at=?, updated_at=? WHERE id=(SELECT user_id FROM email_verification_tokens WHERE token_hash=? AND used_at IS NULL AND expires_at>?) RETURNING id`, [t, t, h, t]],
      ['UPDATE email_verification_tokens SET used_at=? WHERE token_hash=? AND used_at IS NULL', [t, h]]]);
    if (!updated.length) throw new HttpError(400, 'INVALID_TOKEN', 'This verification link is invalid, expired or already used.');
    await svc.log(updated[0].id, 'email_verified', ctx.device);
    return ok('Email verified.');
  });

  add('POST', '/api/auth/resend-verification', async ctx => {
    notDemo(ctx.user);
    await svc.rateLimit('resend', ctx.user.id, 3, HOUR);
    if (ctx.user.email_verified_at) return ok('Your email is already verified.');
    if (!mail.configured) throw new HttpError(503, 'EMAIL_NOT_CONFIGURED', 'Email delivery is not configured on this server. Nothing was sent.');
    if (!await sendVerification(ctx.user.id, ctx.user.email)) throw new HttpError(502, 'EMAIL_FAILED', 'The email provider did not accept the message.');
    return ok('Verification email sent.');
  }, { auth: true });

  add('POST', '/api/auth/change-password', async ctx => {
    notDemo(ctx.user); await reauth(ctx, ctx.body.currentPassword);
    const { password } = validate(ctx.body, ['password']);
    if (ctx.body.confirmPassword !== password) throw new HttpError(422, 'VALIDATION', 'Passwords do not match.', { confirmPassword: 'Passwords do not match.' });
    if (password === ctx.body.currentPassword) throw new HttpError(422, 'VALIDATION', 'Choose a new password.', { password: 'Must differ from the current password.' });
    const t = Date.now(), session = svc.newSession(ctx.user.id, ctx.device, !!ctx.user.remember);
    await db.tx([
      ['UPDATE users SET password_hash=?, password_changed_at=?, updated_at=? WHERE id=?', [await S.hashPassword(password), t, t, ctx.user.id]],
      ['DELETE FROM sessions WHERE user_id=?', [ctx.user.id]],
      ['DELETE FROM password_reset_tokens WHERE user_id=?', [ctx.user.id]], session.stmt]);
    ctx.setSession(session, !!ctx.user.remember);
    await svc.log(ctx.user.id, 'password_changed', ctx.device);
    return ok('Password changed. Other devices were signed out.');
  }, { auth: true });

  add('POST', '/api/mfa/setup', async ctx => {
    notDemo(ctx.user); await reauth(ctx, ctx.body.currentPassword);
    if (ctx.user.totp_secret) throw new HttpError(409, 'MFA_ON', 'Two-factor authentication is already on.');
    const secret = S.base32(crypto.randomBytes(20));
    await db.run('UPDATE users SET totp_pending=? WHERE id=?', [S.seal(cfg.appSecret, secret), ctx.user.id]);
    return ok('Add this key to your authenticator app, then confirm a code.', { secret,
      uri: `otpauth://totp/LOKI_AUTH:${encodeURIComponent(ctx.user.username)}?secret=${secret}&issuer=LOKI_AUTH` });
  }, { auth: true });

  add('POST', '/api/mfa/enable', async ctx => {
    notDemo(ctx.user); await svc.rateLimit('mfa', ctx.user.id, 8, 15 * 60e3);
    const pending = ctx.user.totp_pending;
    const step = pending && S.checkTotp(S.unseal(cfg.appSecret, pending), str(ctx.body.code).trim());
    if (!step) throw new HttpError(422, 'MFA_INVALID', 'That code is not valid.', { code: 'Check the code and your device clock.' });
    const codes = Array.from({ length: 8 }, () => crypto.randomBytes(5).toString('hex').toUpperCase());
    await db.tx([['UPDATE users SET totp_secret=totp_pending, totp_pending=NULL, totp_last_step=? WHERE id=?', [step, ctx.user.id]],
      ['DELETE FROM recovery_codes WHERE user_id=?', [ctx.user.id]],
      ...codes.map(c => ['INSERT INTO recovery_codes(user_id,code_hash) VALUES(?,?)', [ctx.user.id, S.sha256(c)]]),
      ['DELETE FROM sessions WHERE user_id=? AND id<>?', [ctx.user.id, ctx.user.session_id]]]);
    await svc.log(ctx.user.id, 'mfa_enabled', ctx.device);
    return ok('Two-factor authentication is on. Save your recovery codes now.', { recoveryCodes: codes });
  }, { auth: true });

  add('POST', '/api/mfa/disable', async ctx => {
    notDemo(ctx.user); await reauth(ctx, ctx.body.currentPassword);
    await db.tx([['UPDATE users SET totp_secret=NULL, totp_pending=NULL WHERE id=?', [ctx.user.id]],
      ['DELETE FROM recovery_codes WHERE user_id=?', [ctx.user.id]]]);
    await svc.log(ctx.user.id, 'mfa_disabled', ctx.device);
    return ok('Two-factor authentication is off.');
  }, { auth: true });


  // Public LOKI_FEAST content: drafts are never exposed.
  add('GET', '/api/feast/recipes', async () => {
    const rows = await db.all(
      "SELECT content_json FROM feast_recipes WHERE status='published' ORDER BY updated_at DESC LIMIT 200"
    );
    return ok('Published recipes.', {
      recipes: rows.map(r => JSON.parse(r.content_json))
    });
  });

  add('GET', '/api/feast/recipes/:id', async ctx => {
    const id = ctx.params.id;
    if (!/^[a-z0-9][a-z0-9-]{0,79}$/.test(id)) {
      throw new HttpError(404, 'NOT_FOUND', 'Recipe not found.');
    }
    const row = await db.get(
      "SELECT content_json FROM feast_recipes WHERE id=? AND status='published'",
      [id]
    );
    if (!row) throw new HttpError(404, 'NOT_FOUND', 'Recipe not found.');
    return ok('Published recipe.', { recipe: JSON.parse(row.content_json) });
  });

  add('GET', '/api/feast/collections', async () => {
    const rows = await db.all(
      "SELECT content_json FROM feast_collections WHERE status='published' ORDER BY updated_at DESC LIMIT 100"
    );
    return ok('Published collections.', {
      collections: rows.map(r => JSON.parse(r.content_json))
    });
  });

  add('GET', '/api/feast/profile', async () => {
    const row = await db.get(
      'SELECT content_json FROM feast_creator_profiles ORDER BY updated_at DESC LIMIT 1'
    );
    return ok('Creator profile.', {
      profile: row ? JSON.parse(row.content_json) : null
    });
  });


// Creator-only LOKI_FEAST content management.
// Content is draft by default. Only an explicit publish status is public.
add('PUT', '/api/feast/recipes/:id', async ctx => {
  const id = Feast.id(ctx.params.id);
  const content = Feast.recipe(ctx.body.recipe, id);
  const state = Feast.status(ctx.body.status);
  const now = Date.now();

  const existing = await db.get(
    'SELECT id, creator_id FROM feast_recipes WHERE id=?',
    [id]
  );
  if (existing && existing.creator_id !== ctx.user.id) {
    throw new HttpError(409, 'CONTENT_ID_CONFLICT', 'That recipe ID is already in use.');
  }

  let saved;
  try {
    saved = await db.run(
      `INSERT INTO feast_recipes(id,creator_id,content_json,status,created_at,updated_at)
       VALUES(?,?,?,?,?,?)
       ON CONFLICT(id) DO UPDATE SET
         content_json=excluded.content_json,
         status=excluded.status,
         updated_at=excluded.updated_at
       WHERE feast_recipes.creator_id=excluded.creator_id
       RETURNING id`,
      [id, ctx.user.id, JSON.stringify(content), state, now, now]
    );
  } catch (error) {
    if (String(error?.message || '').includes('FEAST_RECIPE_IN_PUBLISHED_COLLECTION')) {
      throw new HttpError(
        409,
        'RECIPE_IN_PUBLISHED_COLLECTION',
        'Remove this recipe from published collections before changing it to a draft.'
      );
    }
    throw error;
  }
  if (!saved.length) {
    throw new HttpError(409, 'CONTENT_ID_CONFLICT', 'That recipe ID is already in use.');
  }

  return ok('Recipe saved.', { recipe: content, status: state });
}, { creator: true, maxBodyBytes: 131072 });

add('DELETE', '/api/feast/recipes/:id', async ctx => {
  const id = Feast.id(ctx.params.id);
  const existing = await db.get(
    'SELECT id FROM feast_recipes WHERE id=? AND creator_id=?',
    [id, ctx.user.id]
  );
  if (!existing) throw new HttpError(404, 'NOT_FOUND', 'Recipe not found.');

  // Do not leave broken recipe references inside Creator collections.
  const collections = await db.all(
    'SELECT id, content_json FROM feast_collections WHERE creator_id=?',
    [ctx.user.id]
  );
  const usedBy = collections.find(row => {
    try {
      const collection = JSON.parse(row.content_json);
      return Array.isArray(collection.ids) && collection.ids.includes(id);
    } catch {
      return true;
    }
  });
  if (usedBy) {
    throw new HttpError(
      409,
      'RECIPE_IN_USE',
      'Remove this recipe from its collections before deleting it.'
    );
  }

  try {
    await db.run(
      'DELETE FROM feast_recipes WHERE id=? AND creator_id=?',
      [id, ctx.user.id]
    );
  } catch (error) {
    if (String(error?.message || '').includes('FEAST_RECIPE_IN_USE')) {
      throw new HttpError(
        409,
        'RECIPE_IN_USE',
        'Remove this recipe from its collections before deleting it.'
      );
    }
    throw error;
  }
  return ok('Recipe deleted.', { id });
}, { creator: true });

add('PUT', '/api/feast/collections/:id', async ctx => {
  const id = Feast.id(ctx.params.id);
  const content = Feast.collection(ctx.body.collection, id);
  const state = Feast.status(ctx.body.status);
  const now = Date.now();

  // Collections may reference only recipes owned by this Creator.
  // Published collections may reference only published recipes.
  if (content.ids.length) {
    const placeholders = content.ids.map(() => '?').join(',');
    const recipes = await db.all(
      `SELECT id, status FROM feast_recipes
       WHERE creator_id=? AND id IN (${placeholders})`,
      [ctx.user.id, ...content.ids]
    );
    const available = new Map(recipes.map(recipe => [recipe.id, recipe.status]));
    const invalid = content.ids.filter(recipeId => {
      const recipeStatus = available.get(recipeId);
      return !recipeStatus || (state === 'published' && recipeStatus !== 'published');
    });
    if (invalid.length) {
      throw new HttpError(
        422,
        'INVALID_RECIPE_REFERENCE',
        'Every collection recipe must belong to you and be published before the collection can be published.'
      );
    }
  }

  const existing = await db.get(
    'SELECT id, creator_id FROM feast_collections WHERE id=?',
    [id]
  );
  if (existing && existing.creator_id !== ctx.user.id) {
    throw new HttpError(409, 'CONTENT_ID_CONFLICT', 'That collection ID is already in use.');
  }

  let saved;
      try {
        saved = await db.run(
          `INSERT INTO feast_collections(id,creator_id,content_json,status,created_at,updated_at)
           VALUES(?,?,?,?,?,?)
           ON CONFLICT(id) DO UPDATE SET
             content_json=excluded.content_json,
             status=excluded.status,
             updated_at=excluded.updated_at
           WHERE feast_collections.creator_id=excluded.creator_id
           RETURNING id`,
          [id, ctx.user.id, JSON.stringify(content), state, now, now]
        );
      } catch (error) {
        if (String(error?.message || '').includes('FEAST_COLLECTION_RECIPE_INVALID')) {
          throw new HttpError(
            422,
            'INVALID_RECIPE_REFERENCE',
            'The collection references a recipe that is missing, unpublished, or not owned by you.'
          );
        }
        throw error;
      }
  if (!saved.length) {
    throw new HttpError(409, 'CONTENT_ID_CONFLICT', 'That collection ID is already in use.');
  }

  return ok('Collection saved.', { collection: content, status: state });
}, { creator: true, maxBodyBytes: 131072 });

add('DELETE', '/api/feast/collections/:id', async ctx => {
  const id = Feast.id(ctx.params.id);
  const existing = await db.get(
    'SELECT id FROM feast_collections WHERE id=? AND creator_id=?',
    [id, ctx.user.id]
  );
  if (!existing) throw new HttpError(404, 'NOT_FOUND', 'Collection not found.');

  await db.run(
    'DELETE FROM feast_collections WHERE id=? AND creator_id=?',
    [id, ctx.user.id]
  );
  return ok('Collection deleted.', { id });
}, { creator: true });

add('PUT', '/api/feast/profile', async ctx => {
  const content = Feast.profile(ctx.body.profile);
  const row = await db.get('SELECT content_json FROM feast_creator_profiles WHERE creator_id=?', [ctx.user.id]);
  let previous = ''; try { previous = row ? String(JSON.parse(row.content_json).photo || '') : ''; } catch { previous = ''; }

  // The About photo is only ever a picture this creator uploaded through this server (or nothing, or the value already saved).
  // A free-form address is refused: it would let anyone who controls that host see every visitor of the About page.
  const changed = content.photo !== previous;
  if (changed && content.photo) {
    const key = storage && storage.ownedKey(content.photo, ctx.user.id);
    if (!key) throw new HttpError(422, 'PHOTO_NOT_ALLOWED', 'Upload the photo from your gallery; links to other websites are not accepted.', { photo: 'Use the Upload photo button.' });
    let seen; try { seen = await storage.readPublic(key); } catch (e) { logStorage('check', e); throw new HttpError(502, 'MEDIA_STORAGE_UNAVAILABLE', 'Photo storage could not be reached. Please try again.'); }
    if (seen.status !== 200 || !/^image\/jpeg/i.test(seen.type)) throw new HttpError(422, 'PHOTO_NOT_FOUND', 'That photo is no longer in storage. Choose it again and upload it.', { photo: 'Upload the photo again.' });
  }

  await db.run(
    `INSERT INTO feast_creator_profiles(creator_id,content_json,updated_at)
     VALUES(?,?,?)
     ON CONFLICT(creator_id) DO UPDATE SET
       content_json=excluded.content_json,
       updated_at=excluded.updated_at`,
    [ctx.user.id, JSON.stringify(content), Date.now()]
  );

  // After the save succeeded: remove the picture that was replaced or removed, then sweep any abandoned uploads. Best effort and off the
  // request path; a failure only leaves a file behind that the next save sweeps up.
  if (storage) {
    const keep = storage.ownedKey(content.photo, ctx.user.id);
    const old = changed ? storage.ownedKey(previous, ctx.user.id) : null;
    ctx.background((async () => {
      // 1. the picture that was just replaced or removed, by name (does not depend on listing working)
      if (old && old !== keep) { try { await storage.remove([old]); } catch (e) { logStorage('cleanup-old', e); } }
      // 2. anything abandoned in this creator's folder: only our own uuid.jpg files, never the live photo, never anything younger than 10 minutes
      try {
        const prefix = 'creator/' + ctx.user.id + '/', now = Date.now(), doomed = [];
        for (const f of await storage.list(prefix)) {
          const k = prefix + f.name;
          if (k !== keep && k !== old && KEY_RE.test(k) && f.createdAt && now - f.createdAt > ORPHAN_MIN_AGE_MS) doomed.push(k);
        }
        await storage.remove(doomed);
      } catch (e) { logStorage('cleanup-sweep', e); }
    })());
  }
  return ok('Creator profile saved.', { profile: content });
}, { creator: true, maxBodyBytes: 131072 });

// Creator identity is read from the authenticated database session, never from client input.
  add('GET', '/api/creator/me', async ctx => ok('Creator access confirmed.', {
    creator: { id: ctx.user.id, username: ctx.user.username, role: ctx.user.role },
    media: { configured: !!storage }
  }), { creator: true });

  add('GET', '/api/profile', async ctx => ok('Profile.', { user: await publicUser(ctx.user.id) }), { auth: true });

  add('PATCH', '/api/profile', async ctx => {
    const allowed = ['fullName', 'username', 'bio', 'location', 'theme', 'loginAlerts'];
    const keys = Object.keys(ctx.body);
    if (!keys.length || keys.some(k => !allowed.includes(k))) throw new HttpError(422, 'VALIDATION', 'The request contains fields that cannot be changed.');
    const v = validate(ctx.body, keys.filter(k => !['theme', 'loginAlerts'].includes(k)));
    if ('theme' in ctx.body && !['dark', 'light'].includes(ctx.body.theme)) throw new HttpError(422, 'VALIDATION', 'Invalid theme.');
    if ('loginAlerts' in ctx.body && typeof ctx.body.loginAlerts !== 'boolean') throw new HttpError(422, 'VALIDATION', 'Invalid preference.');
    const id = ctx.user.id, list = [['UPDATE users SET updated_at=? WHERE id=?', [Date.now(), id]]];
    if (v.username !== undefined && v.username !== ctx.user.username) {
      notDemo(ctx.user);
      const dup = await taken('', v.username, id); if (dup) throw dup;
      list.push(['UPDATE users SET username=? WHERE id=?', [v.username, id]]);
    }
    for (const [k, col] of [['fullName', 'full_name'], ['bio', 'bio'], ['location', 'location']])
      if (v[k] !== undefined) list.push([`UPDATE profiles SET ${col}=? WHERE user_id=?`, [v[k], id]]);
    if (ctx.body.theme) list.push(['UPDATE user_preferences SET theme=? WHERE user_id=?', [ctx.body.theme, id]]);
    if ('loginAlerts' in ctx.body) list.push(['UPDATE user_preferences SET login_alerts=? WHERE user_id=?', [ctx.body.loginAlerts ? 1 : 0, id]]);
    try { await db.tx(list); } catch (e) { if (/UNIQUE/i.test(e.message)) throw new HttpError(409, 'CONFLICT', 'That username is taken.', { username: 'That username is taken.' }); throw e; }
    await svc.log(id, 'profile_updated', ctx.device);
    return ok('Changes saved.', { user: await publicUser(id) });
  }, { auth: true });

  add('GET', '/api/sessions', async ctx => {
    const rows = await db.all('SELECT id,device,remember,created_at,last_seen_at,expires_at FROM sessions WHERE user_id=? AND expires_at>? ORDER BY created_at DESC', [ctx.user.id, Date.now()]);
    return ok('Active sessions.', { sessions: rows.map(r => ({ id: r.id, device: r.device, remember: !!r.remember, createdAt: r.created_at,
      lastSeenAt: r.last_seen_at, expiresAt: r.expires_at, current: r.id === ctx.user.session_id })) });
  }, { auth: true });

  add('DELETE', '/api/sessions/:id', async ctx => {
    const gone = await db.get('DELETE FROM sessions WHERE id=? AND user_id=? RETURNING id', [ctx.params.id, ctx.user.id]);
    if (!gone) throw new HttpError(404, 'NOT_FOUND', 'Session not found.');
    await svc.log(ctx.user.id, 'session_revoked', ctx.device);
    const current = gone.id === ctx.user.session_id; if (current) ctx.clearSession();
    return ok('Session revoked.', { current });
  }, { auth: true });

  add('POST', '/api/sessions/revoke-others', async ctx => {
    const gone = await db.all('DELETE FROM sessions WHERE user_id=? AND id<>? RETURNING id', [ctx.user.id, ctx.user.session_id]);
    await svc.log(ctx.user.id, 'sessions_revoked', ctx.device);
    return ok(`Signed out ${gone.length} other session(s).`, { revoked: gone.length });
  }, { auth: true });

  add('POST', '/api/sessions/logout-all', async ctx => {
    if (!ctx.user.is_demo) await reauth(ctx, ctx.body.currentPassword);
    await db.run('DELETE FROM sessions WHERE user_id=?', [ctx.user.id]);
    await svc.log(ctx.user.id, 'logout_all', ctx.device); ctx.clearSession();
    return ok('Signed out on all devices.');
  }, { auth: true });

  add('GET', '/api/activity', async ctx => {
    const rows = await db.all('SELECT seq,event,device,created_at,hash FROM activity_logs WHERE user_id=? ORDER BY seq DESC LIMIT 100', [ctx.user.id]);
    return ok('Activity.', { events: rows.map(r => ({ seq: r.seq, event: r.event, device: r.device, createdAt: r.created_at, hash: r.hash.slice(0, 16) })) });
  }, { auth: true });

  add('GET', '/api/activity/verify', async ctx => ok('Chain checked.', await svc.verifyChain(ctx.user.id)), { auth: true });

  // Demo only: adds a real second session row so revocation can be tried on one device. Its token is discarded.
  add('POST', '/api/demo/test-session', async ctx => {
    if (!ctx.user.is_demo) throw new HttpError(403, 'DEMO_ONLY', 'Available to demo accounts only.');
    await svc.rateLimit('test-session', ctx.user.id, 5, HOUR);
    await db.tx([svc.newSession(ctx.user.id, 'Test device (created by you)', false, ctx.user.demo_expires).stmt]);
    await svc.log(ctx.user.id, 'test_session_created', ctx.device);
    return ok('Test session created.');
  }, { auth: true });

  add('POST', '/api/demo/start', async ctx => {
    await svc.rateLimit('demo', ctx.ip, 10, HOUR);
    await svc.cleanup();
    const { id, session } = await svc.startDemo(ctx.device);
    if (ctx.token) await db.run('DELETE FROM sessions WHERE token_hash=?', [S.sha256(ctx.token)]);
    ctx.setSession(session, false);
    const user = await publicUser(id);
    return ok('Demo workspace ready.', { user, expiresAt: user.demoExpiresAt }, 201);
  });

  add('DELETE', '/api/account', async ctx => {
    if (ctx.body.confirm !== 'DELETE') throw new HttpError(422, 'VALIDATION', 'Type DELETE to confirm.', { confirm: 'Type DELETE exactly.' });
    if (!ctx.user.is_demo) await reauth(ctx, ctx.body.currentPassword);
    // Hard delete (cascades). Only a keyed hash and timestamp remain as proof of the request.
    await db.tx([['INSERT INTO account_deletions(ref_hash,deleted_at) VALUES(?,?)', [S.hmac(cfg.appSecret, ctx.user.id), Date.now()]],
      ['DELETE FROM users WHERE id=?', [ctx.user.id]]]);
    ctx.clearSession();
    return ok('Your account and its data were deleted.');
  }, { auth: true });


  // Short-lived, single-use Creator authorization for durable Feast media.
  add('POST', '/api/feast/media/grants', async ctx => {
    const action = ctx.body?.action;
    if (!['upload', 'delete'].includes(action)) {
      throw new HttpError(422, 'INVALID_MEDIA_ACTION', 'Choose a valid media action.');
    }
    await svc.rateLimit('media-grant', ctx.user.id, 30, HOUR);

    const maxBytes = action === 'upload' ? 2 * 1024 * 1024 : 1;
    let mediaKey;

    if (action === 'upload') {
      mediaKey = 'creator/' + ctx.user.id + '/' + crypto.randomUUID() + '.jpg';
    } else {
      mediaKey = String(ctx.body?.mediaKey || '');
      const prefix = 'creator/' + ctx.user.id + '/';
      if (!mediaKey.startsWith(prefix) ||
          !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.jpg$/.test(mediaKey.slice(prefix.length))) {
        throw new HttpError(422, 'INVALID_MEDIA_KEY', 'That media key is not valid.');
      }
    }

    const token = S.randomToken(32);
    const createdAt = Date.now();
    const expiresAt = createdAt + 90 * 1000;

    await db.run(
      `INSERT INTO feast_media_grants
       (token_hash, creator_id, action, media_key, content_type, max_bytes, created_at, expires_at)
       VALUES (?, ?, ?, ?, 'image/jpeg', ?, ?, ?)`,
      [S.sha256(token), ctx.user.id, action, mediaKey, maxBytes, createdAt, expiresAt]
    );

    return ok('Media authorization created.', {
      grant: { token, action, mediaKey, contentType: 'image/jpeg', maxBytes, expiresAt }
    }, 201);
  }, { creator: true, maxBodyBytes: 4096 });

  add('POST', '/api/feast/media/grants/consume', async ctx => {
    const token = String(ctx.body?.token || '');
    const action = ctx.body?.action;
    const mediaKey = String(ctx.body?.mediaKey || '');
    const contentType = String(ctx.body?.contentType || '');
    const size = ctx.body?.size;

    if (token.length < 32 || token.length > 128 ||
        !['upload', 'delete'].includes(action) ||
        contentType !== 'image/jpeg' ||
        !Number.isSafeInteger(size) || size < 0 ||
        (action === 'delete' && size !== 0)) {
      throw new HttpError(422, 'INVALID_MEDIA_GRANT', 'The media authorization details are invalid.');
    }

    const [consumed] = await db.tx([[
      `UPDATE feast_media_grants
       SET consumed_at = ?
       WHERE token_hash = ?
         AND creator_id = ?
         AND action = ?
         AND media_key = ?
         AND content_type = ?
         AND max_bytes >= ?
         AND expires_at > ?
         AND consumed_at IS NULL
       RETURNING token_hash`,
      [Date.now(), S.sha256(token), ctx.user.id, action, mediaKey, contentType, size, Date.now()]
    ]]);

    if (!consumed || consumed.length !== 1) {
      throw new HttpError(403, 'INVALID_MEDIA_GRANT', 'The media authorization is invalid, expired, or already used.');
    }

    return ok('Media authorization accepted.');
  }, { creator: true, maxBodyBytes: 4096 });

  // Upload profile media through the trusted backend. The Supabase secret key never reaches the browser, and nothing is written to this
  // server's disk: the picture goes straight from memory to Supabase Storage.
  add('POST', '/api/feast/media/upload', async ctx => {
    if (!storage) throw new HttpError(503, 'MEDIA_STORAGE_NOT_CONFIGURED', 'Creator photo storage is not configured yet.');
    await svc.rateLimit('media-upload', ctx.user.id, 10, 10 * 60e3);
    const token = String(ctx.body?.token || '');
    const mediaKey = String(ctx.body?.mediaKey || '');
    const contentType = String(ctx.body?.contentType || '');
    const imageBase64 = String(ctx.body?.imageBase64 || '');
    const owner = KEY_RE.exec(mediaKey);
    if (contentType !== 'image/jpeg' || !owner || owner[1] !== ctx.user.id || token.length < 32 || token.length > 128 ||
        imageBase64.length > 2_800_000 || !/^[A-Za-z0-9+/]*={0,2}$/.test(imageBase64)) {
      throw new HttpError(422, 'INVALID_MEDIA', 'Choose a valid JPEG image smaller than 2 MB.');
    }
    const bytes = Buffer.from(imageBase64, 'base64');
    if (!bytes.length || bytes.length > MAX_PHOTO_BYTES || bytes.toString('base64').replace(/=+$/, '') !== imageBase64.replace(/=+$/, '')) {
      throw new HttpError(422, 'INVALID_MEDIA', 'Choose a valid JPEG image smaller than 2 MB.');
    }
    try { inspectJpeg(bytes); } catch { throw new HttpError(422, 'INVALID_MEDIA', 'The selected file is not a valid JPEG image.'); }

    // The single-use grant is spent only after every check above passed, and before anything is sent to Supabase.
    const [consumed] = await db.tx([[
      `UPDATE feast_media_grants SET consumed_at = ?
       WHERE token_hash = ? AND creator_id = ? AND action = 'upload'
         AND media_key = ? AND content_type = 'image/jpeg'
         AND max_bytes >= ? AND expires_at > ? AND consumed_at IS NULL
       RETURNING token_hash`,
      [Date.now(), S.sha256(token), ctx.user.id, mediaKey, bytes.length, Date.now()]
    ]]);
    if (!consumed || consumed.length !== 1) {
      throw new HttpError(403, 'INVALID_MEDIA_GRANT', 'The photo upload authorization is invalid or expired.');
    }
    try { await storage.upload(mediaKey, bytes); }
    catch (e) {
      logStorage('upload', e);
      throw new HttpError(502, 'MEDIA_UPLOAD_FAILED', 'Photo storage could not save the picture. Please try again.');
    }
    return ok('Creator photo uploaded.', { photo: storage.publicUrl(mediaKey), mediaKey });
  }, { creator: true, maxBodyBytes: 3 * 1024 * 1024 });

  // Creator-only: proves that Storage really accepts this server's credential. A healthy /api/health says nothing about Storage.
  add('POST', '/api/feast/media/selftest', async ctx => {
    if (!storage) throw new HttpError(503, 'MEDIA_STORAGE_NOT_CONFIGURED', 'Creator photo storage is not configured yet.');
    await svc.rateLimit('media-selftest', ctx.user.id, 5, HOUR);
    const key = storage.newMediaKey(ctx.user.id), steps = [];
    const run = async (name, fn) => {
      try { const detail = await fn(); steps.push({ step: name, ok: detail.ok !== false, ...detail }); return detail.ok !== false; }
      catch (e) { logStorage(name, e); steps.push({ step: name, ok: false, status: e instanceof StorageError ? e.status : 0 }); return false; }
    };
    let uploaded = false;
    if (await run('upload', async () => { await storage.upload(key, SELFTEST_JPEG); uploaded = true; return {}; })) {
      await run('public-read', async () => { const r = await storage.readPublic(key); return { ok: r.status === 200 && /^image\/jpeg/i.test(r.type), status: r.status, contentType: r.type }; });
    }
    if (uploaded) await run('delete', async () => { await storage.remove([key]); return {}; });
    const good = steps.length === 3 && steps.every(x => x.ok);
    return ok(good ? 'Photo storage works: upload, public read and delete all succeeded.' : 'Photo storage check failed. See the failing step.',
      { configured: true, keyKind: storage.keyKind, bucket: storage.bucket, ok: good, steps });
  }, { creator: true, maxBodyBytes: 1024 });

  return function match(method, pathname) {
    const parts = pathname.split('/');
    for (const r of routes) {
      if (r.method !== method || r.parts.length !== parts.length) continue;
      const params = {};
      if (r.parts.every((p, i) => p.startsWith(':') ? (params[p.slice(1)] = parts[i]) : p === parts[i])) return { ...r, params };
    }
    return null;
  };
}
module.exports = { createRoutes };
