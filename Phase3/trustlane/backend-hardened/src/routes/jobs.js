const router = require('express').Router();
const db = require('../db');
const { asyncHandler, validateIds } = require('../http');
const { authenticate, requireRole } = require('../middleware/auth');
const audit = require('../audit');

router.use(authenticate);
validateIds(router, 'id'); // FIX-AVAIL: non-numeric :id -> 400 instead of crashing the process

// FIX-V07: fully parameterised query; sort is checked against an explicit allow-list of real column
// names instead of being concatenated into the SQL string.
const SORTABLE = new Set(['created_at', 'budget_cents', 'title']);
router.get('/', asyncHandler(async (req, res) => {
  const { q = '', category = '', sort = 'created_at' } = req.query;
  const col = SORTABLE.has(sort) ? sort : 'created_at';
  const params = [];
  let sql = `SELECT id, client_id, title, description, category, budget_cents, status, created_at FROM jobs WHERE status = 'OPEN'`;
  if (q) { params.push(`%${q}%`); sql += ` AND (title ILIKE $${params.length} OR description ILIKE $${params.length})`; }
  if (category) { params.push(category); sql += ` AND category = $${params.length}`; }
  sql += ` ORDER BY ${col} DESC`; // safe: col only ever comes from the allow-list above, never from the request directly
  try {
    const r = await db.query(sql, params);
    res.json(r.rows);
  } catch (e) {
    res.status(400).json({ error: 'invalid search' }); // FIX: no DB error detail/stack leaked to the client
  }
}));

router.get('/:id', asyncHandler(async (req, res) => {
  const r = await db.query('SELECT * FROM jobs WHERE id = $1', [req.params.id]);
  if (!r.rowCount) return res.status(404).json({ error: 'not found' });
  res.json(r.rows[0]);
}));

router.post('/', requireRole('client', 'agency_manager'), asyncHandler(async (req, res) => {
  const { title, description, category, budgetCents } = req.body || {};
  if (!title || !description || !Number.isInteger(budgetCents) || budgetCents <= 0) return res.status(400).json({ error: 'title, description, budgetCents(positive int) required' });
  const r = await db.query('INSERT INTO jobs(client_id,title,description,category,budget_cents) VALUES ($1,$2,$3,$4,$5) RETURNING *',
    [req.user.sub, title, description, category || 'general', budgetCents]);
  await audit(req, 'JOB_CREATE', String(r.rows[0].id));
  res.status(201).json(r.rows[0]);
}));

router.post('/:id/proposals', requireRole('freelancer', 'agency_manager'), asyncHandler(async (req, res) => {
  const { coverLetter, priceCents } = req.body || {};
  if (!coverLetter || !Number.isInteger(priceCents) || priceCents <= 0) return res.status(400).json({ error: 'coverLetter, priceCents(positive int) required' });
  // A proposal on a missing job used to surface as a raw FK error; now an explicit 404 / 409.
  const job = await db.query('SELECT status FROM jobs WHERE id = $1', [req.params.id]);
  if (!job.rowCount) return res.status(404).json({ error: 'not found' });
  if (job.rows[0].status !== 'OPEN') return res.status(409).json({ error: 'job is not open for proposals' });
  const r = await db.query('INSERT INTO proposals(job_id,freelancer_id,cover_letter,price_cents) VALUES ($1,$2,$3,$4) RETURNING *',
    [req.params.id, req.user.sub, coverLetter, priceCents]);
  res.status(201).json(r.rows[0]);
}));

module.exports = router;
