const router = require('express').Router();
const { z } = require('zod');
const db = require('../db');
const { authenticate } = require('../middleware/auth');
const { withdrawLimiter } = require('../ratelimit');
const { asyncHandler, httpError, INT4_MAX } = require('../http');

router.use(authenticate);

router.get('/', asyncHandler(async (req, res) => {
  const w = await db.query('SELECT * FROM wallets WHERE user_id = $1', [req.user.sub]);
  if (!w.rowCount) return res.status(404).json({ error: 'no wallet' });
  const l = await db.query('SELECT * FROM ledger_entries WHERE wallet_id = $1 ORDER BY id DESC LIMIT 50', [w.rows[0].id]);
  res.json({ balanceCents: Number(w.rows[0].balance_cents), ledger: l.rows });
}));

// FIX-V13: amountCents must be a strictly positive integer (zod .positive().int()); negative, zero,
// fractional and NaN values are all rejected before touching the database. Wrapped in a transaction
// with row locks so the debit and credit are atomic.
const transferSchema = z.object({
  toUserId: z.number().int().positive().max(INT4_MAX),
  amountCents: z.number().int().positive().max(Number.MAX_SAFE_INTEGER)
});
router.post('/transfer', asyncHandler(async (req, res) => {
  const parsed = transferSchema.safeParse({ toUserId: Number(req.body?.toUserId), amountCents: Number(req.body?.amountCents) });
  if (!parsed.success) return res.status(400).json({ error: 'toUserId and a positive integer amountCents are required' });
  const { toUserId, amountCents } = parsed.data;
  if (String(toUserId) === String(req.user.sub)) return res.status(400).json({ error: 'cannot transfer to yourself' });
  await db.withTransaction(async (client) => {
    // lock both wallets in id order so two opposite transfers cannot deadlock
    const ws = await client.query('SELECT * FROM wallets WHERE user_id = ANY($1::int[]) ORDER BY id FOR UPDATE', [[Number(req.user.sub), toUserId]]);
    const from = ws.rows.find((w) => String(w.user_id) === String(req.user.sub));
    const to = ws.rows.find((w) => String(w.user_id) === String(toUserId));
    if (!from || !to) throw httpError(404, 'wallet not found');
    if (Number(from.balance_cents) < amountCents) throw httpError(402, 'insufficient funds');
    await client.query('UPDATE wallets SET balance_cents = balance_cents - $1 WHERE id = $2', [amountCents, from.id]);
    await client.query('UPDATE wallets SET balance_cents = balance_cents + $1 WHERE id = $2', [amountCents, to.id]);
    await client.query(`INSERT INTO ledger_entries(wallet_id, amount_cents, kind, ref) VALUES ($1,$2,'TRANSFER_OUT',$3),($4,$5,'TRANSFER_IN',$6)`,
      [from.id, -amountCents, 'to:' + toUserId, to.id, amountCents, 'from:' + req.user.sub]);
  });
  res.json({ ok: true });
}));

// FIX-V14: rate-limited; FIX-V13: amount validated positive.
// FIX-LEDGER: the debit now writes a WITHDRAWAL ledger row (negative amount, ref withdrawal:<id>) in the
// same transaction, so SUM(ledger) reconciles with the balance change. Phase 3 moved the balance with no
// ledger row, which is exactly the blind spot Chain C relies on ("visible only through reconciliation").
router.post('/withdrawals', withdrawLimiter, asyncHandler(async (req, res) => {
  const amountCents = Number(req.body?.amountCents);
  if (!Number.isSafeInteger(amountCents) || amountCents <= 0) return res.status(400).json({ error: 'amountCents must be a positive integer' });
  const result = await db.withTransaction(async (client) => {
    const w = await client.query('SELECT * FROM wallets WHERE user_id = $1 FOR UPDATE', [req.user.sub]);
    if (!w.rowCount) throw httpError(404, 'no wallet');
    if (Number(w.rows[0].balance_cents) < amountCents) throw httpError(402, 'insufficient funds');
    await client.query('UPDATE wallets SET balance_cents = balance_cents - $1 WHERE id = $2', [amountCents, w.rows[0].id]);
    const d = await client.query('INSERT INTO withdrawals(wallet_id, amount_cents) VALUES ($1,$2) RETURNING *', [w.rows[0].id, amountCents]);
    await client.query(`INSERT INTO ledger_entries(wallet_id, amount_cents, kind, ref) VALUES ($1,$2,'WITHDRAWAL',$3)`,
      [w.rows[0].id, -amountCents, 'withdrawal:' + d.rows[0].id]);
    return d.rows[0];
  });
  res.status(201).json(result);
}));

// FIX-V13: the redemption row, the wallet credit and the ledger row are written in ONE transaction, and
// the database enforces UNIQUE(promo_id, user_id) (db/02-hardened.sql). A second redemption by the same
// user - sequential or concurrent - violates the constraint, the whole transaction rolls back (no credit),
// and the client gets 409. Phase 3 claimed this constraint but never shipped it, so all three redemptions
// in the PoC succeeded on a fresh install.
router.post('/promo/redeem', asyncHandler(async (req, res) => {
  const { code } = req.body || {};
  if (typeof code !== 'string' || !code || code.length > 64) return res.status(400).json({ error: 'code required' });
  const p = await db.query('SELECT * FROM promo_codes WHERE code = $1', [code]);
  if (!p.rowCount) return res.status(404).json({ error: 'invalid code' });
  try {
    await db.withTransaction(async (client) => {
      const r = await client.query('INSERT INTO promo_redemptions(promo_id, user_id) VALUES ($1,$2) RETURNING id', [p.rows[0].id, req.user.sub]);
      const w = await client.query('SELECT * FROM wallets WHERE user_id = $1 FOR UPDATE', [req.user.sub]);
      if (!w.rowCount) throw httpError(404, 'no wallet');
      await client.query('UPDATE wallets SET balance_cents = balance_cents + $1 WHERE id = $2', [p.rows[0].amount_cents, w.rows[0].id]);
      await client.query(`INSERT INTO ledger_entries(wallet_id, amount_cents, kind, ref) VALUES ($1,$2,'PROMO',$3)`,
        [w.rows[0].id, p.rows[0].amount_cents, `promo:${p.rows[0].id}:redemption:${r.rows[0].id}`]);
    });
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ error: 'promo code already redeemed by this account' }); // FIX-V13
    throw e;
  }
  res.json({ ok: true, creditedCents: Number(p.rows[0].amount_cents) });
}));

module.exports = router;
