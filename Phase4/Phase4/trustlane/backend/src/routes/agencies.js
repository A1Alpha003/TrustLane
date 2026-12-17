const router = require('express').Router();
const db = require('../db');
const { authenticate, requireRole } = require('../middleware/auth');

router.use(authenticate);

router.post('/', requireRole('agency_manager', 'admin'), async (req, res) => {
  const { name } = req.body || {};
  if (!name) return res.status(400).json({ error: 'name required' });
  const a = await db.query('INSERT INTO agencies(name) VALUES ($1) RETURNING *', [name]);
  await db.query('INSERT INTO wallets(agency_id) VALUES ($1)', [a.rows[0].id]);
  await db.query('UPDATE users SET agency_id = $1 WHERE id = $2', [a.rows[0].id, req.user.sub]);
  res.status(201).json(a.rows[0]);
});

router.post('/:id/invites', requireRole('agency_manager'), async (req, res) => {
  const { email } = req.body || {};
  const u = await db.query('SELECT id FROM users WHERE email = $1', [email]);
  if (!u.rowCount) return res.status(404).json({ error: 'no such user' });
  await db.query('UPDATE users SET agency_id = $1 WHERE id = $2', [req.params.id, u.rows[0].id]);
  await db.query('INSERT INTO memberships(agency_id, user_id, invited_by) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING', [req.params.id, u.rows[0].id, req.user.sub]);
  res.status(201).json({ ok: true });
});

router.get('/:id/members', async (req, res) => {
  // VULN-V05: context-based access control - no check that req.user belongs to agency :id
  const r = await db.query('SELECT id, email, full_name, role FROM users WHERE agency_id = $1', [req.params.id]);
  res.json(r.rows);
});

router.get('/:id/wallet', async (req, res) => {
  // VULN-V05: any authenticated user can read any agency's wallet by changing :id
  const w = await db.query('SELECT * FROM wallets WHERE agency_id = $1', [req.params.id]);
  if (!w.rowCount) return res.status(404).json({ error: 'not found' });
  res.json({ balanceCents: Number(w.rows[0].balance_cents) });
});

module.exports = router;
