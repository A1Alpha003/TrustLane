const router = require('express').Router();
const db = require('../db');
const { authenticate, requireRole } = require('../middleware/auth');

router.use(authenticate);

router.post('/milestones/:id/dispute', async (req, res) => {
  const { reason } = req.body || {};
  const r = await db.query('INSERT INTO disputes(milestone_id, opened_by, reason) VALUES ($1,$2,$3) RETURNING *', [req.params.id, req.user.sub, reason || '']);
  await db.query(`UPDATE milestones SET state = 'DISPUTED' WHERE id = $1`, [req.params.id]);
  res.status(201).json(r.rows[0]);
});

router.post('/:id/evidence', async (req, res) => {
  const { note } = req.body || {};
  const r = await db.query('INSERT INTO dispute_evidence(dispute_id, user_id, note) VALUES ($1,$2,$3) RETURNING *', [req.params.id, req.user.sub, note || '']);
  res.status(201).json(r.rows[0]);
});

// VULN-V05: context-based access control missing - any arbitrator (not just the one assigned)
// can read any dispute's evidence by id.
router.get('/:id/evidence', requireRole('arbitrator', 'admin'), async (req, res) => {
  const r = await db.query('SELECT * FROM dispute_evidence WHERE dispute_id = $1 ORDER BY id', [req.params.id]);
  res.json(r.rows);
});

router.post('/:id/resolve', requireRole('arbitrator'), async (req, res) => {
  const { resolution } = req.body || {};
  // VULN-V05 (same family): resolve does not check arbitrator_id === req.user.sub
  await db.query(`UPDATE disputes SET status = 'RESOLVED', resolution = $1 WHERE id = $2`, [resolution, req.params.id]);
  res.json({ ok: true });
});

module.exports = router;
