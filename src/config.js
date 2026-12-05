'use strict';
const crypto = require('node:crypto');
const { classifyKey, DEFAULT_BUCKET } = require('./storage');

function loadConfig(env = process.env) {
  const production = env.NODE_ENV === 'production';
  const port = Number(env.PORT || 3000);
  const cfg = {
    production, port,
    host: env.HOST || (production ? '0.0.0.0' : '127.0.0.1'),
    // Render sets RENDER_EXTERNAL_URL automatically.
    baseUrl: (env.BASE_URL || env.RENDER_EXTERNAL_URL || `http://localhost:${port}`).replace(/\/+$/, ''),
    appSecret: env.APP_SECRET || (production ? '' : crypto.randomBytes(32).toString('hex')),
    dbDriver: env.DB_DRIVER || (production ? 'turso' : 'sqlite'),
    sqlitePath: env.SQLITE_PATH || 'data/loki-auth.db',
    tursoUrl: env.TURSO_URL || '', tursoToken: env.TURSO_TOKEN || '',
    demoTtlMs: Number(env.DEMO_TTL_MS || 30 * 60 * 1000),
    emailProvider: env.EMAIL_PROVIDER || 'none',
    emailFrom: env.EMAIL_FROM || '', resendKey: env.RESEND_API_KEY || '',
    supabaseUrl: String(env.SUPABASE_URL || '').replace(/\/+$/, ''),
    // SUPABASE_SECRET_KEY takes the newer sb_secret_ key (or a legacy service_role JWT); the legacy variable name is still read.
    supabaseKey: env.SUPABASE_SECRET_KEY || env.SUPABASE_SERVICE_ROLE_KEY || '',
    supabaseBucket: env.SUPABASE_BUCKET || DEFAULT_BUCKET,
    outboxPath: env.OUTBOX_PATH || 'data/outbox.log',
    trustProxy: env.TRUST_PROXY ? env.TRUST_PROXY === 'true' : production,
  };
  const errors = [];
  // Validate the application URL separately from the additional trusted origins.
  let base;
  try {
    base = new URL(cfg.baseUrl);
    if (!['http:', 'https:'].includes(base.protocol) ||
        base.username || base.password ||
        base.pathname !== '/' || base.search || base.hash) {
      throw new Error();
    }
  } catch {
    errors.push('BASE_URL must be an absolute HTTP(S) origin without credentials, paths, query or fragment');
  }

  // Exact HTTPS origins only; never accept wildcards or URL paths.
  const trustedOrigins = new Set();
  if (base) trustedOrigins.add(base.origin);

  for (const value of String(env.TRUSTED_ORIGINS || '').split(',').map(x => x.trim()).filter(Boolean)) {
    try {
      const u = new URL(value);
      if (value.includes('*') || u.origin !== value ||
          u.protocol !== 'https:' || u.username || u.password ||
          u.pathname !== '/' || u.search || u.hash) {
        throw new Error();
      }
      trustedOrigins.add(u.origin);
    } catch {
      errors.push('TRUSTED_ORIGINS must contain exact HTTPS origins without paths or wildcards');
    }
  }
  cfg.trustedOrigins = [...trustedOrigins];
  if (!['sqlite', 'turso'].includes(cfg.dbDriver)) errors.push('DB_DRIVER must be sqlite or turso');
  if (cfg.dbDriver === 'turso' && (!cfg.tursoUrl || !cfg.tursoToken)) errors.push('TURSO_URL and TURSO_TOKEN are required');
  if (!['none', 'resend', 'file'].includes(cfg.emailProvider)) errors.push('EMAIL_PROVIDER must be none, resend or file');
  if (cfg.emailProvider === 'resend' && (!cfg.resendKey || !cfg.emailFrom)) errors.push('RESEND_API_KEY and EMAIL_FROM are required');
  if (!!cfg.supabaseUrl !== !!cfg.supabaseKey) errors.push('SUPABASE_URL and SUPABASE_SECRET_KEY (or legacy SUPABASE_SERVICE_ROLE_KEY) must be configured together');
  if (cfg.supabaseKey) { const k = classifyKey(cfg.supabaseKey); if (k.error) errors.push('SUPABASE_SECRET_KEY cannot be used: ' + k.error); } // never echoes the value
  if (!/^[a-z0-9][a-z0-9._-]{1,62}$/.test(cfg.supabaseBucket)) errors.push('SUPABASE_BUCKET is not a valid bucket name');
  if (cfg.supabaseUrl) {
    try { const u = new URL(cfg.supabaseUrl); if (u.protocol !== 'https:' || u.pathname !== '/' || u.search || u.hash) throw new Error(); }
    catch { errors.push('SUPABASE_URL must be an HTTPS project origin'); }
  }
  if (!Number.isFinite(cfg.demoTtlMs) || cfg.demoTtlMs < 1000) errors.push('DEMO_TTL_MS must be a number >= 1000');
  if (production) {
    if (cfg.appSecret.length < 32) errors.push('APP_SECRET must be at least 32 characters');
    if (cfg.dbDriver !== 'turso') errors.push('Production requires DB_DRIVER=turso');
    if (!cfg.baseUrl.startsWith('https://')) errors.push('BASE_URL must use https');
    if (cfg.emailProvider === 'file') errors.push('EMAIL_PROVIDER=file is for development only');
  }
  if (errors.length) throw new Error('Invalid configuration: ' + errors.join('; ')); // names only, never values
  return cfg;
}
module.exports = { loadConfig };
