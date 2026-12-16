const router = require('express').Router();
const db = require('../db');
const { asyncHandler, validateIds } = require('../http');
const { authenticate, requireRole } = require('../middleware/auth');

router.use(authenticate);
validateIds(router, 'id'); // FIX-AVAIL: non-numeric :id -> 400 instead of crashing the process

router.post('/', requireRole('agency_manager', 'admin'), asyncHandler(async (req, res) => {
  const { name } = req.body || {};
  if (typeof name !== 'string' || !name.trim() || name.length > 200) return res.status(400).json({ error: 'name required' });
  // agency, its wallet and the creator's membership are created atomically; a duplicate name is 409, not 500.
  let agency;
  try {
    agency = await db.withTransaction(async (client) => {
      const a = await client.query('INSERT INTO agencies(name) VALUES ($1) RETURNING *', [name]);
      await client.query('INSERT INTO wallets(agency_id) VALUES ($1)', [a.rows[0].id]);
      await client.query('UPDATE users SET agency_id = $1, token_version = token_version + 1 WHERE id = $2', [a.rows[0].id, req.user.sub]);
      return a.rows[0];
    });
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ error: 'agency name already taken' });
    throw e;
  }
  res.status(201).json(agency);
}));

router.post('/:id/invites', requireRole('agency_manager'), asyncHandler(async (req, res) => {
  // FIX-V05: caller must manage THIS agency, not just be some agency_manager.
  if (String(req.user.agencyId) !== String(req.params.id)) return res.status(403).json({ error: 'not your agency' });
  const { email } = req.body || {};
  const u = await db.query('SELECT id FROM users WHERE email = $1', [email]);
  if (!u.rowCount) return res.status(404).json({ error: 'no such user' });
  await db.query('UPDATE users SET agency_id = $1, token_version = token_version + 1 WHERE id = $2', [req.params.id, u.rows[0].id]);
  await db.query('INSERT INTO memberships(agency_id, user_id, invited_by) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING', [req.params.id, u.rows[0].id, req.user.sub]);
  res.status(201).json({ ok: true });
}));

// FIX-V05: context-based check - caller must belong to the agency they are querying (or be admin).
router.get('/:id/members', asyncHandler(async (req, res) => {
  if (req.user.role !== 'admin' && String(req.user.agencyId) !== String(req.params.id)) return res.status(403).json({ error: 'not your agency' });
  const r = await db.query('SELECT id, email, full_name, role FROM users WHERE agency_id = $1', [req.params.id]);
  res.json(r.rows);
}));

router.get('/:id/wallet', asyncHandler(async (req, res) => {
  // FIX-V05: the single-line check that was missing in the vulnerable build.
  if (req.user.role !== 'admin' && String(req.user.agencyId) !== String(req.params.id)) return res.status(403).json({ error: 'not your agency' });
  const w = await db.query('SELECT * FROM wallets WHERE agency_id = $1', [req.params.id]);
  if (!w.rowCount) return res.status(404).json({ error: 'not found' });
  res.json({ balanceCents: Number(w.rows[0].balance_cents) });
}));

module.exports = router;
