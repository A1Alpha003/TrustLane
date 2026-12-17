const router = require('express').Router();
const db = require('../db');
const { authenticate, requireRole } = require('../middleware/auth');
const audit = require('../audit');
const { asyncHandler, validateIds, httpError } = require('../http');
const { requireParty } = require('../access');
const { releaseToFreelancer, refundToClient } = require('../escrow');

router.use(authenticate);
validateIds(router, 'id'); // FIX-AVAIL: /contracts/abc, /milestones/abc/... -> 400 instead of crashing the process

// FIX-V12 (duplicate-contract family): the whole read-check-write sequence runs inside one DB
// transaction with SELECT ... FOR UPDATE, so a second concurrent accept on the same proposal
// finds status already ACCEPTED and is rejected - no race window.
router.post('/proposals/:id/accept', requireRole('client', 'agency_manager'), asyncHandler(async (req, res) => {
  const result = await db.withTransaction(async (client) => {
    const p = await client.query('SELECT p.*, j.client_id FROM proposals p JOIN jobs j ON j.id = p.job_id WHERE p.id = $1 FOR UPDATE', [req.params.id]);
    if (!p.rowCount) throw httpError(404, 'not found');
    const pr = p.rows[0];
    if (String(pr.client_id) !== String(req.user.sub)) throw httpError(403, 'not your job');
    if (pr.status !== 'PENDING') throw httpError(409, 'proposal is not pending (already accepted or withdrawn)'); // FIX-V12
    const c = await client.query('INSERT INTO contracts(job_id,client_id,freelancer_id,total_cents) VALUES ($1,$2,$3,$4) RETURNING *',
      [pr.job_id, pr.client_id, pr.freelancer_id, pr.price_cents]);
    await client.query(`UPDATE proposals SET status = 'ACCEPTED' WHERE id = $1`, [pr.id]);
    await client.query(`UPDATE jobs SET status = 'IN_PROGRESS' WHERE id = $1`, [pr.job_id]);
    return c.rows[0];
  });
  await audit(req, 'CONTRACT_CREATE', String(result.id));
  res.status(201).json(result);
}));

// FIX-V03: BOLA closed - the caller must be the client or the freelancer on the contract (or admin).
router.get('/contracts/:id', asyncHandler(async (req, res) => {
  const { contract } = await requireParty(req.user, { contractId: req.params.id }, { allowRoles: ['admin'] });
  const m = await db.query('SELECT * FROM milestones WHERE contract_id = $1 ORDER BY id', [contract.id]);
  res.json({ ...contract, milestones: m.rows });
}));

router.get('/contracts', asyncHandler(async (req, res) => {
  const r = await db.query('SELECT * FROM contracts WHERE client_id = $1 OR freelancer_id = $1 ORDER BY id DESC', [req.user.sub]);
  res.json(r.rows);
}));

router.post('/contracts/:id/milestones', requireRole('client', 'agency_manager'), asyncHandler(async (req, res) => {
  const { title, amountCents } = req.body || {};
  if (!title || typeof title !== 'string' || !Number.isSafeInteger(amountCents) || amountCents <= 0) return res.status(400).json({ error: 'title, amountCents(positive int) required' });
  await requireParty(req.user, { contractId: req.params.id }, { side: 'client' }); // FIX-V03
  const m = await db.query('INSERT INTO milestones(contract_id,title,amount_cents) VALUES ($1,$2,$3) RETURNING *', [req.params.id, title, amountCents]);
  res.status(201).json(m.rows[0]);
}));

router.post('/milestones/:id/fund', requireRole('client', 'agency_manager'), asyncHandler(async (req, res) => {
  const result = await db.withTransaction(async (client) => {
    const { milestone: ms } = await requireParty(req.user, { milestoneId: req.params.id }, { q: client, forUpdate: true, side: 'client' });
    if (ms.state !== 'DRAFT') throw httpError(409, 'milestone not in DRAFT');
    const w = await client.query('SELECT * FROM wallets WHERE user_id = $1 FOR UPDATE', [req.user.sub]);
    if (Number(w.rows[0].balance_cents) < Number(ms.amount_cents)) throw httpError(402, 'insufficient funds');
    await client.query('UPDATE wallets SET balance_cents = balance_cents - $1 WHERE id = $2', [ms.amount_cents, w.rows[0].id]);
    await client.query(`INSERT INTO ledger_entries(wallet_id, amount_cents, kind, ref) VALUES ($1,$2,'ESCROW_FUND',$3)`, [w.rows[0].id, -ms.amount_cents, 'milestone:' + ms.id]);
    await client.query(`UPDATE milestones SET state = 'FUNDED' WHERE id = $1`, [ms.id]);
    return { id: ms.id, state: 'FUNDED' };
  });
  await audit(req, 'MILESTONE_FUND', String(result.id));
  res.json(result);
}));

// FIX-V12 (state-skip): explicit state machine - only FUNDED -> SUBMITTED is allowed. The check and the
// update are one conditional UPDATE, so two concurrent calls cannot both pass the check.
router.post('/milestones/:id/submit', requireRole('freelancer', 'agency_manager'), asyncHandler(async (req, res) => {
  const { milestone } = await requireParty(req.user, { milestoneId: req.params.id }, { side: 'freelancer' });
  const u = await db.query(`UPDATE milestones SET state = 'SUBMITTED' WHERE id = $1 AND state = 'FUNDED' RETURNING id`, [milestone.id]);
  if (!u.rowCount) return res.status(409).json({ error: `cannot submit from state ${milestone.state}, must be FUNDED` });
  res.json({ id: milestone.id, state: 'SUBMITTED' });
}));

router.post('/milestones/:id/approve', requireRole('client', 'agency_manager'), asyncHandler(async (req, res) => {
  const { milestone } = await requireParty(req.user, { milestoneId: req.params.id }, { side: 'client' });
  const u = await db.query(`UPDATE milestones SET state = 'APPROVED' WHERE id = $1 AND state = 'SUBMITTED' RETURNING id`, [milestone.id]);
  if (!u.rowCount) return res.status(409).json({ error: `cannot approve from state ${milestone.state}, must be SUBMITTED` }); // FIX-V12
  await audit(req, 'MILESTONE_APPROVE', String(milestone.id));
  res.json({ id: milestone.id, state: 'APPROVED' });
}));

// FIX-V12: the classic TOCTOU race is closed with SELECT ... FOR UPDATE inside one transaction, PLUS
// an idempotency key so a retried/duplicate client request cannot double-release even across transactions.
router.post('/milestones/:id/release', requireRole('client', 'agency_manager'), asyncHandler(async (req, res) => {
  const idemKey = req.header('Idempotency-Key');
  if (idemKey !== undefined && !/^[A-Za-z0-9_-]{1,100}$/.test(idemKey)) return res.status(400).json({ error: 'Idempotency-Key must be 1-100 chars of [A-Za-z0-9_-]' });
  const result = await db.withTransaction(async (client) => {
    if (idemKey) {
      const seen = await client.query('SELECT 1 FROM ledger_entries WHERE ref = $1', ['idem:' + idemKey]);
      if (seen.rowCount) throw httpError(409, 'duplicate request (idempotency key already used)');
    }
    const { milestone: ms, contract } = await requireParty(req.user, { milestoneId: req.params.id }, { q: client, forUpdate: true, side: 'client' });
    if (ms.state !== 'APPROVED') throw httpError(409, `cannot release from state ${ms.state}, must be APPROVED`); // FIX-V12: state machine, RELEASED is terminal
    return releaseToFreelancer(client, ms, contract.freelancer_id, idemKey ? 'idem:' + idemKey : 'milestone:' + ms.id);
  });
  await audit(req, 'MILESTONE_RELEASE', String(result.id));
  res.json(result);
}));

// FIX-V03 + FIX-V12: refund is no longer open to any client/agency_manager on any milestone.
//  - FIX-V03: only the client of THIS contract may call it (requireParty, side 'client').
//  - FIX-V12: the client may only refund escrow the freelancer has not delivered against (state FUNDED).
//    Once work is SUBMITTED or the milestone is DISPUTED, money can only leave escrow through
//    approve+release or through the assigned arbitrator's resolution (POST /disputes/:id/resolve).
//    RELEASED and REFUNDED are terminal, which closes the Phase 3 "release, dispute, then refund"
//    double-spend where the freelancer kept the payout and the client was refunded as well.
router.post('/milestones/:id/refund', requireRole('client', 'agency_manager'), asyncHandler(async (req, res) => {
  const result = await db.withTransaction(async (client) => {
    const { milestone: ms, contract } = await requireParty(req.user, { milestoneId: req.params.id }, { q: client, forUpdate: true, side: 'client' });
    if (ms.state === 'SUBMITTED' || ms.state === 'DISPUTED') throw httpError(409, `cannot refund from state ${ms.state}: open or wait for a dispute resolution`);
    if (ms.state !== 'FUNDED') throw httpError(409, `cannot refund from state ${ms.state}`);
    return refundToClient(client, ms, contract.client_id, 'milestone:' + ms.id);
  });
  await audit(req, 'MILESTONE_REFUND', String(result.id));
  res.json(result);
}));

module.exports = router;
