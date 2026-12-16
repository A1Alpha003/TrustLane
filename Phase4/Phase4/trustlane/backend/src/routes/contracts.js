const router = require('express').Router();
const db = require('../db');
const { authenticate, requireRole } = require('../middleware/auth');
const audit = require('../audit');

router.use(authenticate);

router.post('/proposals/:id/accept', requireRole('client', 'agency_manager'), async (req, res) => {
  // VULN-V12 (state skip / duplication family): proposal status is not checked, so calling this
  // twice on the same proposal id creates two contracts for the same job/price.
  const p = await db.query('SELECT p.*, j.client_id FROM proposals p JOIN jobs j ON j.id = p.job_id WHERE p.id = $1', [req.params.id]);
  if (!p.rowCount) return res.status(404).json({ error: 'not found' });
  const pr = p.rows[0];
  if (String(pr.client_id) !== String(req.user.sub)) return res.status(403).json({ error: 'not your job' });
  const c = await db.query('INSERT INTO contracts(job_id,client_id,freelancer_id,total_cents) VALUES ($1,$2,$3,$4) RETURNING *',
    [pr.job_id, pr.client_id, pr.freelancer_id, pr.price_cents]);
  await db.query(`UPDATE proposals SET status = 'ACCEPTED' WHERE id = $1`, [pr.id]);
  await db.query(`UPDATE jobs SET status = 'IN_PROGRESS' WHERE id = $1`, [pr.job_id]);
  await audit(req, 'CONTRACT_CREATE', String(c.rows[0].id));
  res.status(201).json(c.rows[0]);
});

// VULN-V03: BOLA. Any authenticated user can read any contract and its milestones by id.
router.get('/contracts/:id', async (req, res) => {
  const c = await db.query('SELECT * FROM contracts WHERE id = $1', [req.params.id]);
  if (!c.rowCount) return res.status(404).json({ error: 'not found' });
  const m = await db.query('SELECT * FROM milestones WHERE contract_id = $1 ORDER BY id', [req.params.id]);
  res.json({ ...c.rows[0], milestones: m.rows });
});

router.get('/contracts', async (req, res) => {
  const r = await db.query('SELECT * FROM contracts WHERE client_id = $1 OR freelancer_id = $1 ORDER BY id DESC', [req.user.sub]);
  res.json(r.rows);
});

router.post('/contracts/:id/milestones', requireRole('client', 'agency_manager'), async (req, res) => {
  const { title, amountCents } = req.body || {};
  if (!title || !Number.isInteger(amountCents)) return res.status(400).json({ error: 'title, amountCents(int) required' });
  const c = await db.query('SELECT * FROM contracts WHERE id = $1', [req.params.id]);
  if (!c.rowCount) return res.status(404).json({ error: 'not found' });
  if (String(c.rows[0].client_id) !== String(req.user.sub)) return res.status(403).json({ error: 'not your contract' });
  const m = await db.query('INSERT INTO milestones(contract_id,title,amount_cents) VALUES ($1,$2,$3) RETURNING *', [req.params.id, title, amountCents]);
  res.status(201).json(m.rows[0]);
});

router.post('/milestones/:id/fund', requireRole('client', 'agency_manager'), async (req, res) => {
  const m = await db.query('SELECT m.*, c.client_id FROM milestones m JOIN contracts c ON c.id = m.contract_id WHERE m.id = $1', [req.params.id]);
  if (!m.rowCount) return res.status(404).json({ error: 'not found' });
  const ms = m.rows[0];
  if (String(ms.client_id) !== String(req.user.sub)) return res.status(403).json({ error: 'not your contract' });
  if (ms.state !== 'DRAFT') return res.status(409).json({ error: 'milestone not in DRAFT' });
  const w = await db.query('SELECT * FROM wallets WHERE user_id = $1', [req.user.sub]);
  if (Number(w.rows[0].balance_cents) < Number(ms.amount_cents)) return res.status(402).json({ error: 'insufficient funds' });
  await db.query('UPDATE wallets SET balance_cents = balance_cents - $1 WHERE id = $2', [ms.amount_cents, w.rows[0].id]);
  await db.query(`INSERT INTO ledger_entries(wallet_id, amount_cents, kind, ref) VALUES ($1,$2,'ESCROW_FUND',$3)`, [w.rows[0].id, -ms.amount_cents, 'milestone:' + ms.id]);
  await db.query(`UPDATE milestones SET state = 'FUNDED' WHERE id = $1`, [ms.id]);
  await audit(req, 'MILESTONE_FUND', String(ms.id));
  res.json({ id: ms.id, state: 'FUNDED' });
});

router.post('/milestones/:id/submit', requireRole('freelancer', 'agency_manager'), async (req, res) => {
  const m = await db.query('SELECT m.*, c.freelancer_id FROM milestones m JOIN contracts c ON c.id = m.contract_id WHERE m.id = $1', [req.params.id]);
  if (!m.rowCount) return res.status(404).json({ error: 'not found' });
  // VULN-V12 (state-skip): no check that state === 'FUNDED' before allowing SUBMITTED
  await db.query(`UPDATE milestones SET state = 'SUBMITTED' WHERE id = $1`, [req.params.id]);
  res.json({ id: Number(req.params.id), state: 'SUBMITTED' });
});

router.post('/milestones/:id/approve', requireRole('client', 'agency_manager'), async (req, res) => {
  const m = await db.query('SELECT m.*, c.client_id FROM milestones m JOIN contracts c ON c.id = m.contract_id WHERE m.id = $1', [req.params.id]);
  if (!m.rowCount) return res.status(404).json({ error: 'not found' });
  if (String(m.rows[0].client_id) !== String(req.user.sub)) return res.status(403).json({ error: 'not your contract' });
  await db.query(`UPDATE milestones SET state = 'APPROVED' WHERE id = $1`, [req.params.id]);
  await audit(req, 'MILESTONE_APPROVE', req.params.id);
  res.json({ id: Number(req.params.id), state: 'APPROVED' });
});

// VULN-V12: classic TOCTOU race. Balance/state check and the credit are two separate statements
// with no transaction or row lock, and no idempotency key - concurrent calls both pass the check.
router.post('/milestones/:id/release', requireRole('client', 'agency_manager'), async (req, res) => {
  const m = await db.query('SELECT m.*, c.freelancer_id FROM milestones m JOIN contracts c ON c.id = m.contract_id WHERE m.id = $1', [req.params.id]);
  if (!m.rowCount) return res.status(404).json({ error: 'not found' });
  const ms = m.rows[0];
  // intentionally missing: no DB-level lock / transaction around the check-then-act sequence below
  if (ms.state === 'RELEASED') return res.status(409).json({ error: 'already released' }); // check...
  await new Promise(r => setTimeout(r, 150));                                              // ...window...
  const fee = Math.floor(Number(ms.amount_cents) * 0.10);
  const net = Number(ms.amount_cents) - fee;
  const fw = await db.query('SELECT * FROM wallets WHERE user_id = $1', [ms.freelancer_id]);
  await db.query('UPDATE wallets SET balance_cents = balance_cents + $1 WHERE id = $2', [net, fw.rows[0].id]);
  await db.query(`INSERT INTO ledger_entries(wallet_id, amount_cents, kind, ref) VALUES ($1,$2,'ESCROW_RELEASE',$3)`, [fw.rows[0].id, net, 'milestone:' + ms.id]);
  await db.query(`UPDATE milestones SET state = 'RELEASED' WHERE id = $1`, [ms.id]);         // ...then write
  await audit(req, 'MILESTONE_RELEASE', req.params.id);
  res.json({ id: ms.id, state: 'RELEASED', netCents: net, feeCents: fee });
});

router.post('/milestones/:id/refund', requireRole('client', 'agency_manager'), async (req, res) => {
  const m = await db.query('SELECT m.*, c.client_id FROM milestones m JOIN contracts c ON c.id = m.contract_id WHERE m.id = $1', [req.params.id]);
  if (!m.rowCount) return res.status(404).json({ error: 'not found' });
  const ms = m.rows[0];
  const w = await db.query('SELECT * FROM wallets WHERE user_id = $1', [ms.client_id]);
  await db.query('UPDATE wallets SET balance_cents = balance_cents + $1 WHERE id = $2', [ms.amount_cents, w.rows[0].id]);
  await db.query(`INSERT INTO ledger_entries(wallet_id, amount_cents, kind, ref) VALUES ($1,$2,'REFUND',$3)`, [w.rows[0].id, ms.amount_cents, 'milestone:' + ms.id]);
  await db.query(`UPDATE milestones SET state = 'REFUNDED' WHERE id = $1`, [ms.id]);
  res.json({ id: ms.id, state: 'REFUNDED' });
});

module.exports = router;
