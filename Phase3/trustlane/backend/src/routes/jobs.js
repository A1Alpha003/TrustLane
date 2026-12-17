const router = require('express').Router();
const db = require('../db');
const { authenticate, requireRole } = require('../middleware/auth');
const audit = require('../audit');

router.use(authenticate);

// GET /api/v1/jobs?q=&category=&sort=
// VULN-V07: q, category and sort are concatenated into raw SQL.
router.get('/', async (req, res) => {
  const { q = '', category = '', sort = 'created_at' } = req.query;
  let sql = `SELECT id, client_id, title, description, category, budget_cents, status, created_at FROM jobs WHERE status = 'OPEN'`;
  if (q) sql += ` AND (title ILIKE '%${q}%' OR description ILIKE '%${q}%')`;
  if (category) sql += ` AND category = '${category}'`;
  sql += ` ORDER BY ${sort} DESC`;
  try {
    const r = await db.query(sql);
    res.json(r.rows);
  } catch (e) { res.status(400).json({ error: 'query failed', detail: e.message }); }   // verbose DB errors
});

router.get('/:id', async (req, res) => {
  const r = await db.query('SELECT * FROM jobs WHERE id = $1', [req.params.id]);
  if (!r.rowCount) return res.status(404).json({ error: 'not found' });
  res.json(r.rows[0]);
});

router.post('/', requireRole('client', 'agency_manager'), async (req, res) => {
  const { title, description, category, budgetCents } = req.body || {};
  if (!title || !description || !Number.isInteger(budgetCents)) return res.status(400).json({ error: 'title, description, budgetCents(int) required' });
  const r = await db.query('INSERT INTO jobs(client_id,title,description,category,budget_cents) VALUES ($1,$2,$3,$4,$5) RETURNING *',
    [req.user.sub, title, description, category || 'general', budgetCents]);
  await audit(req, 'JOB_CREATE', String(r.rows[0].id));
  res.status(201).json(r.rows[0]);
});

// POST /api/v1/jobs/:id/proposals
router.post('/:id/proposals', requireRole('freelancer', 'agency_manager'), async (req, res) => {
  const { coverLetter, priceCents } = req.body || {};
  if (!coverLetter || !Number.isInteger(priceCents)) return res.status(400).json({ error: 'coverLetter, priceCents(int) required' });
  const r = await db.query('INSERT INTO proposals(job_id,freelancer_id,cover_letter,price_cents) VALUES ($1,$2,$3,$4) RETURNING *',
    [req.params.id, req.user.sub, coverLetter, priceCents]);
  res.status(201).json(r.rows[0]);
});

module.exports = router;
