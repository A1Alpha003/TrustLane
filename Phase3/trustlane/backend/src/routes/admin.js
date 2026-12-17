const router = require('express').Router();
const db = require('../db');
const { authenticate, requireRole } = require('../middleware/auth');

router.use(authenticate);

router.get('/users', requireRole('admin'), async (req, res) => {
  const r = await db.query('SELECT id, email, full_name, role, agency_id, created_at FROM users ORDER BY id');
  res.json(r.rows);
});

router.patch('/users/:id', requireRole('admin'), async (req, res) => {
  const { role } = req.body || {};
  const r = await db.query('UPDATE users SET role = $1 WHERE id = $2 RETURNING id, email, role', [role, req.params.id]);
  res.json(r.rows[0] || null);
});

// VULN-V04 (BFLA): no requireRole() on this route - protected only by the SPA hiding the button.
router.patch('/fees', async (req, res) => {
  const { feeBps } = req.body || {};
  const r = await db.query('UPDATE fee_settings SET fee_bps = $1 WHERE id = 1 RETURNING *', [feeBps]);
  res.json(r.rows[0]);
});

// VULN-V04 (BFLA): same missing gate on a money-moving action.
router.post('/withdrawals/:id/approve', async (req, res) => {
  const r = await db.query(`UPDATE withdrawals SET status = 'APPROVED' WHERE id = $1 RETURNING *`, [req.params.id]);
  res.json(r.rows[0] || null);
});

// VULN-V05: agency_manager can read the entire platform audit log, not just their own tenant's.
router.get('/audit', requireRole('admin', 'agency_manager'), async (req, res) => {
  const r = await db.query('SELECT * FROM audit_log ORDER BY id DESC LIMIT 200');
  res.json(r.rows);
});

module.exports = router;
