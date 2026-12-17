const router = require('express').Router();
const db = require('../db');
const { authenticate, requireRole } = require('../middleware/auth');
const audit = require('../audit');
const { asyncHandler, validateIds, httpError } = require('../http');
const { requireParty } = require('../access');
const { releaseToFreelancer, refundToClient } = require('../escrow');

router.use(authenticate);
validateIds(router, 'id'); // FIX-AVAIL

const DISPUTABLE = ['FUNDED', 'SUBMITTED'];

// FIX-V03 + FIX-V12 + FIX-M7: opening a dispute.
//  - FIX-V03: only the client or freelancer of the milestone's contract may open one (was: anyone).
//  - FIX-V12: only while money is actually in escrow and not yet paid out (FUNDED or SUBMITTED).
//    DRAFT, APPROVED, RELEASED, REFUNDED and DISPUTED give 409. Phase 3 let a RELEASED milestone be
//    flipped to DISPUTED and then refunded, paying the same escrow out twice.
//  - FIX-M7: an arbitrator is assigned at creation (fewest open disputes, then lowest id), so the
//    dispute can be resolved by someone other than an admin. If no arbitrator account exists the
//    dispute is created unassigned and an admin assigns one with PATCH /admin/disputes/:id/arbitrator.
router.post('/milestones/:id/dispute', asyncHandler(async (req, res) => {
  const reason = req.body?.reason;
  if (typeof reason !== 'string' || !reason.trim() || reason.length > 2000) return res.status(400).json({ error: 'reason (1-2000 chars) required' });
  const dispute = await db.withTransaction(async (client) => {
    const { milestone: ms } = await requireParty(req.user, { milestoneId: req.params.id }, { q: client, forUpdate: true });
    if (!DISPUTABLE.includes(ms.state)) throw httpError(409, `cannot open a dispute from state ${ms.state}, must be FUNDED or SUBMITTED`);
    const arb = await client.query(
      `SELECT u.id FROM users u
         LEFT JOIN disputes d ON d.arbitrator_id = u.id AND d.status = 'OPEN'
        WHERE u.role = 'arbitrator'
        GROUP BY u.id ORDER BY count(d.id), u.id LIMIT 1`);
    const arbitratorId = arb.rowCount ? arb.rows[0].id : null;
    const r = await client.query(
      'INSERT INTO disputes(milestone_id, opened_by, arbitrator_id, reason) VALUES ($1,$2,$3,$4) RETURNING *',
      [ms.id, req.user.sub, arbitratorId, reason]);
    await client.query(`UPDATE milestones SET state = 'DISPUTED' WHERE id = $1`, [ms.id]);
    return r.rows[0];
  });
  await audit(req, 'DISPUTE_OPEN', `${dispute.id} milestone:${dispute.milestone_id} arbitrator:${dispute.arbitrator_id}`);
  res.status(201).json(dispute);
}));

// FIX-V03: only a party to the disputed contract may add evidence (was: any logged-in user, to any dispute).
router.post('/:id/evidence', asyncHandler(async (req, res) => {
  const note = req.body?.note;
  if (typeof note !== 'string' || !note.trim() || note.length > 5000) return res.status(400).json({ error: 'note (1-5000 chars) required' });
  const { dispute } = await requireParty(req.user, { disputeId: req.params.id });
  if (dispute.status !== 'OPEN') return res.status(409).json({ error: 'dispute is closed' });
  const r = await db.query('INSERT INTO dispute_evidence(dispute_id, user_id, note) VALUES ($1,$2,$3) RETURNING *', [dispute.id, req.user.sub, note]);
  res.status(201).json(r.rows[0]);
}));

// FIX-V05: context-based scoping - only the arbitrator actually ASSIGNED to this dispute (or an admin)
// may read its evidence; any other arbitrator gets 403, closing the cross-dispute confidentiality leak.
router.get('/:id/evidence', requireRole('arbitrator', 'admin'), asyncHandler(async (req, res) => {
  const d = await db.query('SELECT * FROM disputes WHERE id = $1', [req.params.id]);
  if (!d.rowCount) return res.status(404).json({ error: 'not found' });
  if (req.user.role !== 'admin' && String(d.rows[0].arbitrator_id) !== String(req.user.sub)) {
    return res.status(403).json({ error: 'you are not the arbitrator assigned to this dispute' });
  }
  const r = await db.query('SELECT * FROM dispute_evidence WHERE dispute_id = $1 ORDER BY id', [req.params.id]);
  res.json(r.rows);
}));

// FIX-V05: same assignment check on the write path.
// FIX-V12: resolution now settles the escrow, exactly once. outcome 'refund' returns the amount to the
// contract's client, 'release' pays the freelancer (minus fee). The dispute and milestone rows are
// locked, the dispute must be OPEN and the milestone DISPUTED, so a second resolve gets 409.
router.post('/:id/resolve', requireRole('arbitrator', 'admin'), asyncHandler(async (req, res) => {
  const { resolution, outcome } = req.body || {};
  if (!['refund', 'release'].includes(outcome)) return res.status(400).json({ error: "outcome must be 'refund' or 'release'" });
  if (typeof resolution !== 'string' || !resolution.trim() || resolution.length > 2000) return res.status(400).json({ error: 'resolution (1-2000 chars) required' });
  const result = await db.withTransaction(async (client) => {
    const d = await client.query('SELECT * FROM disputes WHERE id = $1 FOR UPDATE', [req.params.id]);
    if (!d.rowCount) throw httpError(404, 'not found');
    const dispute = d.rows[0];
    if (req.user.role !== 'admin' && String(dispute.arbitrator_id) !== String(req.user.sub)) {
      throw httpError(403, 'you are not the arbitrator assigned to this dispute');
    }
    if (dispute.status !== 'OPEN') throw httpError(409, 'dispute already resolved');
    const m = await client.query(
      'SELECT m.*, c.client_id, c.freelancer_id FROM milestones m JOIN contracts c ON c.id = m.contract_id WHERE m.id = $1 FOR UPDATE OF m',
      [dispute.milestone_id]);
    const ms = m.rows[0];
    if (ms.state !== 'DISPUTED') throw httpError(409, `milestone is ${ms.state}, not DISPUTED`);
    const ref = `dispute:${dispute.id}`;
    const settled = outcome === 'refund'
      ? await refundToClient(client, ms, ms.client_id, ref)
      : await releaseToFreelancer(client, ms, ms.freelancer_id, ref);
    await client.query(`UPDATE disputes SET status = 'RESOLVED', resolution = $1 WHERE id = $2`, [resolution, dispute.id]);
    return { ok: true, disputeId: dispute.id, outcome, milestone: settled };
  });
  await audit(req, 'DISPUTE_RESOLVE', `${result.disputeId} ${outcome}`);
  res.json(result);
}));

module.exports = router;
