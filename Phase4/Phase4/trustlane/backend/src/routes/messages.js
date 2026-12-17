const router = require('express').Router();
const db = require('../db');
const { authenticate } = require('../middleware/auth');

router.use(authenticate);

// VULN-V08: message body is stored and returned completely unsanitised; the SPA renders it with
// dangerouslySetInnerHTML, so a script tag here executes in the viewer's browser (incl. Arbitrator/Admin).
router.get('/:contractId/messages', async (req, res) => {
  const r = await db.query('SELECT * FROM messages WHERE contract_id = $1 ORDER BY id', [req.params.contractId]);
  res.json(r.rows);
});

router.post('/:contractId/messages', async (req, res) => {
  const { body } = req.body || {};
  const r = await db.query('INSERT INTO messages(contract_id, sender_id, body) VALUES ($1,$2,$3) RETURNING *', [req.params.contractId, req.user.sub, body || '']);
  res.status(201).json(r.rows[0]);
});

module.exports = router;
