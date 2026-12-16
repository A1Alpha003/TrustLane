const router = require('express').Router();
const db = require('../db');
const { asyncHandler, validateIds } = require('../http');
const audit = require('../audit');
const { authenticate, requireRole } = require('../middleware/auth');

router.use(authenticate);
validateIds(router, 'id'); // FIX-AVAIL: non-numeric :id -> 400 instead of crashing the process
router.use(requireRole('admin')); // FIX-V04: a single deny-by-default gate in front of EVERY /admin/* route,
                                   // rather than remembering to add requireRole() to each handler individually.

router.get('/users', asyncHandler(async (req, res) => {
  const r = await db.query('SELECT id, email, full_name, role, agency_id, created_at FROM users ORDER BY id');
  res.json(r.rows);
}));

router.patch('/users/:id', asyncHandler(async (req, res) => {
  const { role } = req.body || {};
  const allowed = ['client', 'freelancer', 'agency_manager', 'arbitrator', 'admin'];
  if (!allowed.includes(role)) return res.status(400).json({ error: 'invalid role' });
  // FIX-V01: bump token_version so the target user's existing tokens are invalidated the moment their role changes.
  const r = await db.query('UPDATE users SET role = $1, token_version = token_version + 1 WHERE id = $2 RETURNING id, email, role', [role, req.params.id]);
  res.json(r.rows[0] || null);
}));

router.patch('/fees', asyncHandler(async (req, res) => {
  const feeBps = Number(req.body?.feeBps);
  if (!Number.isInteger(feeBps) || feeBps < 0 || feeBps > 10000) return res.status(400).json({ error: 'feeBps must be an integer 0-10000' });
  const r = await db.query('UPDATE fee_settings SET fee_bps = $1 WHERE id = 1 RETURNING *', [feeBps]);
  res.json(r.rows[0]);
}));

router.post('/withdrawals/:id/approve', asyncHandler(async (req, res) => {
  const r = await db.query(`UPDATE withdrawals SET status = 'APPROVED' WHERE id = $1 RETURNING *`, [req.params.id]);
  res.json(r.rows[0] || null);
}));

// FIX-M7: disputes are auto-assigned an arbitrator when opened (routes/disputes.js). This endpoint lets an
// admin (re)assign one - e.g. when no arbitrator existed at creation time, or to move a case - so a
// dispute never stays unresolvable by anyone but an admin.
router.patch('/disputes/:id/arbitrator', asyncHandler(async (req, res) => {
  const arbitratorId = Number(req.body?.arbitratorId);
  if (!Number.isInteger(arbitratorId) || arbitratorId <= 0 || arbitratorId > 2147483647) return res.status(400).json({ error: 'arbitratorId must be a positive integer' });
  const a = await db.query(`SELECT id FROM users WHERE id = $1 AND role = 'arbitrator'`, [arbitratorId]);
  if (!a.rowCount) return res.status(400).json({ error: 'arbitratorId is not an arbitrator' });
  const d = await db.query(`UPDATE disputes SET arbitrator_id = $1 WHERE id = $2 AND status = 'OPEN' RETURNING id, milestone_id, arbitrator_id, status`, [arbitratorId, req.params.id]);
  if (!d.rowCount) return res.status(404).json({ error: 'no open dispute with that id' });
  await audit(req, 'DISPUTE_ASSIGN', `${req.params.id}->${arbitratorId}`);
  res.json(d.rows[0]);
}));

// FIX-V05: audit log is admin-only now (agency_manager's broad access to the GLOBAL log was removed);
// a future per-tenant audit view for managers would filter by their own agency_id explicitly.
router.get('/audit', asyncHandler(async (req, res) => {
  const r = await db.query('SELECT * FROM audit_log ORDER BY id DESC LIMIT 200');
  res.json(r.rows);
}));

module.exports = router;
