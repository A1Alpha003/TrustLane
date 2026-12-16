const router = require('express').Router();
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const db = require('../db');
const cfg = require('../config');
const audit = require('../audit');

function issueTokens(user) {
  const access = jwt.sign({ sub: String(user.id), role: user.role, agencyId: user.agency_id }, cfg.jwtSecret, { expiresIn: cfg.accessTtl });
  const refresh = crypto.randomBytes(24).toString('hex');
  return { access, refresh };
}

router.post('/register', async (req, res) => {
  const { email, password, fullName, role } = req.body || {};
  if (!email || !password || !fullName) return res.status(400).json({ error: 'email, password, fullName required' });
  const r = ['client', 'freelancer'].includes(role) ? role : 'client';
  const exists = await db.query('SELECT 1 FROM users WHERE email = $1', [email]);
  if (exists.rowCount) return res.status(409).json({ error: 'email already registered' });   // VULN-V02 family: enumeration
  const hash = await bcrypt.hash(password, 10);
  const u = await db.query('INSERT INTO users(email,password_hash,full_name,role) VALUES ($1,$2,$3,$4) RETURNING id, email, full_name, role',
    [email, hash, fullName, r]);
  await db.query('INSERT INTO wallets(user_id) VALUES ($1)', [u.rows[0].id]);
  res.status(201).json(u.rows[0]);
});

// VULN-V14: no rate limit / lockout on login
router.post('/login', async (req, res) => {
  const { email, password } = req.body || {};
  const r = await db.query('SELECT * FROM users WHERE email = $1', [email]);
  if (!r.rowCount) return res.status(401).json({ error: 'unknown user' });
  const user = r.rows[0];
  if (!(await bcrypt.compare(password || '', user.password_hash))) return res.status(401).json({ error: 'wrong password' });
  const { access, refresh } = issueTokens(user);
  await db.query('INSERT INTO refresh_tokens(user_id, token) VALUES ($1,$2)', [user.id, refresh]);
  req.user = { sub: user.id };
  await audit(req, 'LOGIN', user.email);
  res.json({ accessToken: access, refreshToken: refresh, user: { id: user.id, email: user.email, fullName: user.full_name, role: user.role } });
});

// VULN-V01: refresh tokens never rotate/expire
router.post('/refresh', async (req, res) => {
  const { refreshToken } = req.body || {};
  const r = await db.query('SELECT u.* FROM refresh_tokens t JOIN users u ON u.id = t.user_id WHERE t.token = $1', [refreshToken]);
  if (!r.rowCount) return res.status(401).json({ error: 'invalid refresh token' });
  res.json({ accessToken: issueTokens(r.rows[0]).access });
});

// VULN-V01: logout is client-side only; server keeps every token valid
router.post('/logout', (req, res) => res.json({ ok: true }));

// VULN-V02: predictable reset token (timestamp-derived, 6 hex chars), no real expiry enforcement, uniform-looking
// response but token itself is guessable and is emailed back in the API response for "dev convenience"
router.post('/forgot', async (req, res) => {
  const { email } = req.body || {};
  const r = await db.query('SELECT id FROM users WHERE email = $1', [email]);
  if (!r.rowCount) return res.json({ ok: true }); // looks uniform...
  const ts = Math.floor(Date.now() / 1000);
  const token = ts.toString(16); // predictable: just the unix time in hex
  await db.query('UPDATE users SET reset_token = $1, reset_token_expires = now() + interval \'10 years\' WHERE id = $2', [token, r.rows[0].id]);
  await audit(req, 'PASSWORD_RESET_REQUEST', email);
  res.json({ ok: true, devResetToken: token }); // VULN: token leaked in response for "testing"
});

router.post('/reset', async (req, res) => {
  const { email, token, newPassword } = req.body || {};
  const r = await db.query('SELECT * FROM users WHERE email = $1 AND reset_token = $2', [email, token]);
  if (!r.rowCount) return res.status(400).json({ error: 'invalid token' });
  const hash = await bcrypt.hash(newPassword, 10);
  await db.query('UPDATE users SET password_hash = $1, reset_token = NULL WHERE id = $2', [hash, r.rows[0].id]);
  res.json({ ok: true });
});

module.exports = router;
