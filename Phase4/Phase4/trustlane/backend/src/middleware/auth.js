const jwt = require('jsonwebtoken');
const cfg = require('../config');

// Authenticates a request from "Authorization: Bearer <jwt>".
// VULN-V01: algorithm list is not pinned; only the signature is checked (no issuer/audience, no denylist).
function authenticate(req, res, next) {
  const h = req.headers.authorization || '';
  const token = h.startsWith('Bearer ') ? h.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'missing token' });
  try {
    req.user = jwt.verify(token, cfg.jwtSecret);   // payload: { sub, role, agencyId }
    next();
  } catch (e) {
    res.status(401).json({ error: 'invalid token' });
  }
}

// Role gate. Used on /admin in the skeleton; the planned V04 flaw (missing gate on selected admin routes) comes in Phase 2.
function requireRole(...roles) {
  return (req, res, next) => (roles.includes(req.user.role) ? next() : res.status(403).json({ error: 'forbidden' }));
}

module.exports = { authenticate, requireRole };
