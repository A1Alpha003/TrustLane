const router = require('express').Router();
const db = require('../db');
const { authenticate } = require('../middleware/auth');

router.use(authenticate);

router.get('/', async (req, res) => {
  const w = await db.query('SELECT * FROM wallets WHERE user_id = $1', [req.user.sub]);
  if (!w.rowCount) return res.status(404).json({ error: 'no wallet' });
  const l = await db.query('SELECT * FROM ledger_entries WHERE wallet_id = $1 ORDER BY id DESC LIMIT 50', [w.rows[0].id]);
  res.json({ balanceCents: Number(w.rows[0].balance_cents), ledger: l.rows });
});

// VULN-V13: no validation that amountCents is a positive integer - negative values credit the sender.
router.post('/transfer', async (req, res) => {
  const { toUserId, amountCents } = req.body || {};
  const from = await db.query('SELECT * FROM wallets WHERE user_id = $1', [req.user.sub]);
  const to = await db.query('SELECT * FROM wallets WHERE user_id = $1', [toUserId]);
  if (!from.rowCount || !to.rowCount) return res.status(404).json({ error: 'wallet not found' });
  await db.query('UPDATE wallets SET balance_cents = balance_cents - $1 WHERE id = $2', [amountCents, from.rows[0].id]);
  await db.query('UPDATE wallets SET balance_cents = balance_cents + $1 WHERE id = $2', [amountCents, to.rows[0].id]);
  await db.query(`INSERT INTO ledger_entries(wallet_id, amount_cents, kind, ref) VALUES ($1,$2,'TRANSFER_OUT',$3),($4,$5,'TRANSFER_IN',$3)`,
    [from.rows[0].id, -amountCents, 'to:' + toUserId, to.rows[0].id, amountCents]);
  res.json({ ok: true });
});

router.post('/withdrawals', async (req, res) => {
  const { amountCents } = req.body || {};
  const w = await db.query('SELECT * FROM wallets WHERE user_id = $1', [req.user.sub]);
  // VULN-V14: no per-day withdrawal limit or rate limit despite being planned in the Scope Pack
  await db.query('UPDATE wallets SET balance_cents = balance_cents - $1 WHERE id = $2', [amountCents, w.rows[0].id]);
  const d = await db.query('INSERT INTO withdrawals(wallet_id, amount_cents) VALUES ($1,$2) RETURNING *', [w.rows[0].id, amountCents]);
  res.status(201).json(d.rows[0]);
});

// VULN-V13: promo code has no per-user redemption constraint - the same code can be redeemed repeatedly
router.post('/promo/redeem', async (req, res) => {
  const { code } = req.body || {};
  const p = await db.query('SELECT * FROM promo_codes WHERE code = $1', [code]);
  if (!p.rowCount) return res.status(404).json({ error: 'invalid code' });
  const w = await db.query('SELECT * FROM wallets WHERE user_id = $1', [req.user.sub]);
  await db.query('UPDATE wallets SET balance_cents = balance_cents + $1 WHERE id = $2', [p.rows[0].amount_cents, w.rows[0].id]);
  await db.query('INSERT INTO promo_redemptions(promo_id, user_id) VALUES ($1,$2)', [p.rows[0].id, req.user.sub]);
  await db.query(`INSERT INTO ledger_entries(wallet_id, amount_cents, kind, ref) VALUES ($1,$2,'PROMO',$3)`, [w.rows[0].id, p.rows[0].amount_cents, code]);
  res.json({ ok: true, creditedCents: p.rows[0].amount_cents });
});

module.exports = router;
