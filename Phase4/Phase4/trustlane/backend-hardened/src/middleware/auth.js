const jwt = require('jsonwebtoken');
const cfg = require('../config');
const db = require('../db');

// FIX-V01: algorithm pinned to HS256 only (no "alg":"none" or confusion attacks), AND the token's
// embedded token_version is re-checked against the CURRENT value in the database on every request.
// This closes the Chain-A gap from Phase 2: a role change (or any privilege-relevant change) bumps
// token_version server-side, which immediately invalidates every token issued before the change,
// even ones that have not expired yet.
async function authenticate(req, res, next) {
  const h = req.headers.authorization || '';
  const token = h.startsWith('Bearer ') ? h.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'missing token' });
  try {
    const payload = jwt.verify(token, cfg.jwtSecret, { algorithms: ['HS256'] });
    const u = await db.query('SELECT id, role, agency_id, token_version FROM users WHERE id = $1', [payload.sub]);
    if (!u.rowCount) return res.status(401).json({ error: 'invalid token' });
    if (Number(payload.tv) !== Number(u.rows[0].token_version)) {
      return res.status(401).json({ error: 'token revoked - please log in again' }); // FIX-V01
    }
    req.user = { sub: String(u.rows[0].id), role: u.rows[0].role, agencyId: u.rows[0].agency_id };
    next();
  } catch (e) {
    res.status(401).json({ error: 'invalid token' });
  }
}

function requireRole(...roles) {
  return (req, res, next) => (roles.includes(req.user.role) ? next() : res.status(403).json({ error: 'forbidden' }));
}

module.exports = { authenticate, requireRole };
