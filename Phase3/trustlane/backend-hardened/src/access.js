const db = require('./db');
const { httpError } = require('./http');

// FIX-V03: one shared object-level check for "is the caller a party to this contract?".
// Phase 3 copied a slightly different inline check into each route and several write routes
// (message POST, dispute POST, evidence POST, refund) had none at all. Every contract-scoped
// route now goes through requireParty(), which the report's section 7.2 recommended.
//
//   ref:  exactly one of { contractId } | { milestoneId } | { disputeId }
//   opts.q          - a transaction client to run on (defaults to the pool)
//   opts.forUpdate  - lock the milestone / dispute row (use inside a transaction)
//   opts.side       - 'client' or 'freelancer': require that particular side of the contract
//   opts.allowRoles - roles that may pass without being a party (e.g. ['admin'])
//
// Throws 404 when the object does not exist and 403 when the caller is not allowed. Returns
// { contract, milestone, dispute, side } where side is 'client', 'freelancer' or null.
async function requireParty(user, ref, opts = {}) {
  const q = opts.q || db;
  const lock = opts.forUpdate ? ' FOR UPDATE' : '';
  let contract; let milestone = null; let dispute = null;

  if (ref.disputeId !== undefined) {
    const r = await q.query(
      `SELECT d.* FROM disputes d WHERE d.id = $1${lock}`, [ref.disputeId]);
    if (!r.rowCount) throw httpError(404, 'dispute not found');
    dispute = r.rows[0];
    ref = { milestoneId: dispute.milestone_id };
  }
  if (ref.milestoneId !== undefined) {
    const r = await q.query(
      `SELECT m.* FROM milestones m WHERE m.id = $1${lock}`, [ref.milestoneId]);
    if (!r.rowCount) throw httpError(404, 'milestone not found');
    milestone = r.rows[0];
    ref = { contractId: milestone.contract_id };
  }
  const c = await q.query('SELECT * FROM contracts WHERE id = $1', [ref.contractId]);
  if (!c.rowCount) throw httpError(404, 'contract not found');
  contract = c.rows[0];

  const uid = String(user.sub);
  const side = String(contract.client_id) === uid ? 'client'
    : String(contract.freelancer_id) === uid ? 'freelancer' : null;
  const allowed = opts.side ? side === opts.side : side !== null;
  if (!allowed && !(opts.allowRoles || []).includes(user.role)) {
    throw httpError(403, opts.side ? `only the contract's ${opts.side} may do this` : 'not a party to this contract');
  }
  return { contract, milestone, dispute, side };
}

module.exports = { requireParty };
