const router = require('express').Router();
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const { z } = require('zod');
const db = require('../db');
const cfg = require('../config');
const audit = require('../audit');
const { asyncHandler } = require('../http');
const { loginLimiter, forgotLimiter, resetLimiter, registerLimiter } = require('../ratelimit');

const BCRYPT_COST = 12;
// FIX-V02: a real bcrypt hash (same cost as real accounts) used only to burn the same CPU time when the
// email is unknown, so "no such account" and "wrong password" take about as long as each other.
const DUMMY_HASH = bcrypt.hashSync(crypto.randomBytes(16).toString('hex'), BCRYPT_COST);

function issueTokens(user) {
  // FIX-V01: token_version is embedded as 'tv' and checked on every request by the auth middleware;
  // bumping it (on role change, password change, or logout-all) invalidates every outstanding token at once.
  const access = jwt.sign({ sub: String(user.id), tv: user.token_version }, cfg.jwtSecret, { expiresIn: cfg.accessTtl, algorithm: 'HS256' });
  const refresh = crypto.randomBytes(32).toString('hex'); // FIX-V01: cryptographically random, stored hashed below
  return { access, refresh };
}
const refreshHash = (t) => crypto.createHash('sha256').update(t).digest('hex');

// FIX-V01: every refresh token row now carries expires_at = now() + JWT_REFRESH_TTL.
async function storeRefresh(q, userId, refresh) {
  await q.query(
    `INSERT INTO refresh_tokens(user_id, token, expires_at) VALUES ($1, $2, now() + make_interval(secs => $3))`,
    [userId, refreshHash(refresh), cfg.refreshTtlSeconds]);
}

const registerSchema = z.object({
  email: z.string().email().max(254), password: z.string().min(8).max(128), fullName: z.string().min(1).max(200),
  role: z.enum(['client', 'freelancer']).optional()
});

// FIX-V02: the response is byte-for-byte identical whether or not the email is already registered
// (Phase 3 returned {ok:true} for an existing email but the new user row for a new one, which still
// let an attacker enumerate accounts). The existing-email branch also runs a bcrypt hash so both
// branches cost the same time. The caller learns nothing until they log in.
const REGISTER_RESPONSE = { ok: true, message: 'If this email can be registered, the account is ready. Please log in.' };
router.post('/register', registerLimiter, asyncHandler(async (req, res) => {
  const parsed = registerSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid input', detail: parsed.error.issues });
  const { email, password, fullName, role } = parsed.data;
  const hash = await bcrypt.hash(password, BCRYPT_COST); // always computed: same cost on both branches
  try {
    await db.withTransaction(async (client) => {
      const u = await client.query(
        'INSERT INTO users(email,password_hash,full_name,role) VALUES ($1,$2,$3,$4) ON CONFLICT (email) DO NOTHING RETURNING id',
        [email, hash, fullName, role || 'client']);
      if (u.rowCount) await client.query('INSERT INTO wallets(user_id) VALUES ($1)', [u.rows[0].id]);
    });
  } catch (e) {
    if (e.code !== '23505') throw e; // concurrent duplicate: same answer as any other existing email
  }
  res.status(201).json(REGISTER_RESPONSE);
}));

// FIX-V14: express-rate-limit on login (8 attempts / 15 min / IP).
router.post('/login', loginLimiter, asyncHandler(async (req, res) => {
  const { email, password } = req.body || {};
  if (typeof email !== 'string' || typeof password !== 'string') return res.status(401).json({ error: 'invalid email or password' });
  const r = await db.query('SELECT * FROM users WHERE email = $1', [email]);
  // FIX-V02: same message AND roughly the same time whether or not the account exists - an unknown
  // email is compared against DUMMY_HASH so bcrypt's cost is paid on both paths.
  const user = r.rows[0];
  const ok = await bcrypt.compare(password, user ? user.password_hash : DUMMY_HASH);
  if (!user || !ok) return res.status(401).json({ error: 'invalid email or password' });
  const { access, refresh } = issueTokens(user);
  await storeRefresh(db, user.id, refresh);
  req.user = { sub: user.id };
  await audit(req, 'LOGIN', user.email);
  res.json({ accessToken: access, refreshToken: refresh, user: { id: user.id, email: user.email, fullName: user.full_name, role: user.role } });
}));

// FIX-V01: refresh tokens are single-use (rotated), revocable AND expire after JWT_REFRESH_TTL.
// The revoke is a single conditional UPDATE, so two concurrent uses of one token cannot both succeed.
router.post('/refresh', asyncHandler(async (req, res) => {
  const { refreshToken } = req.body || {};
  if (typeof refreshToken !== 'string' || !refreshToken) return res.status(400).json({ error: 'refreshToken required' });
  const result = await db.withTransaction(async (client) => {
    const t = await client.query(
      `UPDATE refresh_tokens SET revoked = true
        WHERE token = $1 AND revoked = false AND expires_at > now()
        RETURNING user_id`, [refreshHash(refreshToken)]);
    if (!t.rowCount) return null; // unknown, already used, revoked or expired
    const u = await client.query('SELECT id, token_version FROM users WHERE id = $1', [t.rows[0].user_id]);
    const tokens = issueTokens(u.rows[0]);
    await storeRefresh(client, u.rows[0].id, tokens.refresh);
    return tokens;
  });
  if (!result) return res.status(401).json({ error: 'invalid refresh token' });
  res.json({ accessToken: result.access, refreshToken: result.refresh });
}));

// FIX-V01: logout has a real server-side effect - revoke all of this user's refresh tokens AND bump
// token_version so every outstanding access token is rejected by the auth middleware immediately.
router.post('/logout', asyncHandler(async (req, res) => {
  const h = req.headers.authorization || '';
  const token = h.startsWith('Bearer ') ? h.slice(7) : null;
  if (token) {
    let payload = null;
    try { payload = jwt.verify(token, cfg.jwtSecret, { algorithms: ['HS256'] }); } catch (e) { /* already invalid */ }
    if (payload) {
      await db.query('UPDATE users SET token_version = token_version + 1 WHERE id = $1', [payload.sub]);
      await db.query('UPDATE refresh_tokens SET revoked = true WHERE user_id = $1', [payload.sub]);
    }
  }
  res.json({ ok: true });
}));

// FIX-V02: CSPRNG token (32 random bytes), only its SHA-256 hash is stored, 15-minute expiry enforced
// at query time, single-use (cleared on success), and NEVER returned in the API response. In production
// this would be emailed; here it is only logged server-side for the team's own testing.
router.post('/forgot', forgotLimiter, asyncHandler(async (req, res) => {
  const { email } = req.body || {};
  if (typeof email === 'string') {
    const r = await db.query('SELECT id FROM users WHERE email = $1', [email]);
    if (r.rowCount) {
      const token = crypto.randomBytes(32).toString('hex');
      const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
      await db.query('UPDATE users SET reset_token = $1, reset_token_expires = now() + interval \'15 minutes\' WHERE id = $2', [tokenHash, r.rows[0].id]);
      console.log(`[DEV ONLY - would be emailed] password reset token for ${email}: ${token}`);
    }
  }
  res.json({ ok: true }); // FIX-V02: identical response body whether or not the account exists
}));

// FIX-V14: /auth/reset is now rate-limited too (Phase 3 limited /forgot but not the endpoint that
// actually consumes the token).
router.post('/reset', resetLimiter, asyncHandler(async (req, res) => {
  const { email, token, newPassword } = req.body || {};
  if (typeof newPassword !== 'string' || newPassword.length < 8 || newPassword.length > 128) return res.status(400).json({ error: 'password must be 8-128 characters' });
  if (typeof email !== 'string' || typeof token !== 'string') return res.status(400).json({ error: 'invalid or expired token' });
  const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
  const r = await db.query('SELECT * FROM users WHERE email = $1 AND reset_token = $2 AND reset_token_expires > now()', [email, tokenHash]);
  if (!r.rowCount) return res.status(400).json({ error: 'invalid or expired token' });
  const hash = await bcrypt.hash(newPassword, BCRYPT_COST);
  await db.query('UPDATE users SET password_hash = $1, reset_token = NULL, reset_token_expires = NULL, token_version = token_version + 1 WHERE id = $2',
    [hash, r.rows[0].id]);
  await db.query('UPDATE refresh_tokens SET revoked = true WHERE user_id = $1', [r.rows[0].id]); // FIX-V01: password change kills all sessions
  res.json({ ok: true });
}));

module.exports = router;
