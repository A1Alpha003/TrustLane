const router = require('express').Router();
const db = require('../db');
const { authenticate } = require('../middleware/auth');
const audit = require('../audit');

router.use(authenticate);

// GET /api/v1/me
router.get('/me', async (req, res) => {
  const r = await db.query('SELECT id, email, full_name, role, agency_id, bio FROM users WHERE id = $1', [req.user.sub]);
  res.json(r.rows[0]);
});

// PATCH /api/v1/me - VULN-V06: mass assignment. Every body key becomes a column to update (role, agency_id, ...).
router.patch('/me', async (req, res) => {
  const keys = Object.keys(req.body || {});
  if (!keys.length) return res.status(400).json({ error: 'nothing to update' });
  const cols = keys.map((k, i) => `${k} = $${i + 1}`).join(', ');
  try {
    const r = await db.query(`UPDATE users SET ${cols} WHERE id = $${keys.length + 1} RETURNING id, email, full_name, role, agency_id, bio`,
      [...keys.map(k => req.body[k]), req.user.sub]);
    await audit(req, 'PROFILE_UPDATE', keys.join(','));
    res.json(r.rows[0]);
  } catch (e) { res.status(400).json({ error: e.message }); }
});

// GET /api/v1/users/:id - VULN-V06: excessive data exposure (returns the whole row incl. password_hash) to any logged-in user
router.get('/users/:id', async (req, res) => {
  const r = await db.query('SELECT * FROM users WHERE id = $1', [req.params.id]);
  if (!r.rowCount) return res.status(404).json({ error: 'not found' });
  res.json(r.rows[0]);
});

module.exports = router;
