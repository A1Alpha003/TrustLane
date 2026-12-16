// Money movements out of escrow. Both helpers MUST be called inside db.withTransaction() with the
// milestone row already locked (SELECT ... FOR UPDATE) and its state already checked by the caller.
// They are shared by the client-driven routes (release / refund) and by the arbitrator's dispute
// resolution, so every path that moves escrow money writes exactly one ledger row and one terminal state.

async function releaseToFreelancer(client, ms, freelancerId, ledgerRef) {
  const fee = await client.query('SELECT fee_bps FROM fee_settings WHERE id = 1');
  const bps = fee.rows[0]?.fee_bps ?? 1000;
  const feeCents = Math.floor(Number(ms.amount_cents) * bps / 10000);
  const net = Number(ms.amount_cents) - feeCents;
  const fw = await client.query('SELECT * FROM wallets WHERE user_id = $1 FOR UPDATE', [freelancerId]);
  await client.query('UPDATE wallets SET balance_cents = balance_cents + $1 WHERE id = $2', [net, fw.rows[0].id]);
  await client.query(`INSERT INTO ledger_entries(wallet_id, amount_cents, kind, ref) VALUES ($1,$2,'ESCROW_RELEASE',$3)`,
    [fw.rows[0].id, net, ledgerRef]);
  await client.query(`UPDATE milestones SET state = 'RELEASED' WHERE id = $1`, [ms.id]);
  return { id: ms.id, state: 'RELEASED', netCents: net, feeCents };
}

async function refundToClient(client, ms, clientId, ledgerRef) {
  const w = await client.query('SELECT * FROM wallets WHERE user_id = $1 FOR UPDATE', [clientId]);
  await client.query('UPDATE wallets SET balance_cents = balance_cents + $1 WHERE id = $2', [ms.amount_cents, w.rows[0].id]);
  await client.query(`INSERT INTO ledger_entries(wallet_id, amount_cents, kind, ref) VALUES ($1,$2,'REFUND',$3)`,
    [w.rows[0].id, ms.amount_cents, ledgerRef]);
  await client.query(`UPDATE milestones SET state = 'REFUNDED' WHERE id = $1`, [ms.id]);
  return { id: ms.id, state: 'REFUNDED', refundedCents: Number(ms.amount_cents) };
}

module.exports = { releaseToFreelancer, refundToClient };
