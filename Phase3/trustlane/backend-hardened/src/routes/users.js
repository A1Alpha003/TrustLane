const router = require('express').Router();
const { z } = require('zod');
const db = require('../db');
const { authenticate } = require('../middleware/auth');
const audit = require('../audit');
const { asyncHandler, validateIds } = require('../http');

router.use(authenticate);
validateIds(router, 'id'); // FIX-AVAIL: /users/abc -> 400, not a process crash

router.get('/me', asyncHandler(async (req, res) => {
  const r = await db.query('SELECT id, email, full_name, role, agency_id, bio FROM users WHERE id = $1', [req.user.sub]);
  res.json(r.rows[0]);
}));

// FIX-V06 (write side): explicit allow-list schema - role, agency_id, email, password_hash can NEVER
// be set through this route, however the request body is shaped. Zod .strict() rejects unknown keys outright.
const patchMeSchema = z.object({ fullName: z.string().min(1).max(200).optional(), bio: z.string().max(2000).optional() }).strict();
router.patch('/me', asyncHandler(async (req, res) => {
  const parsed = patchMeSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'only fullName and bio may be updated', detail: parsed.error.issues });
  const { fullName, bio } = parsed.data;
  const r = await db.query(
    'UPDATE users SET full_name = COALESCE($1, full_name), bio = COALESCE($2, bio) WHERE id = $3 RETURNING id, email, full_name, role, agency_id, bio',
    [fullName, bio, req.user.sub]);
  await audit(req, 'PROFILE_UPDATE', Object.keys(parsed.data).join(','));
  res.json(r.rows[0]);
}));

// FIX-V06 (read side): response serialiser only ever selects non-sensitive public fields - no password_hash,
// no reset_token, no email exposed to arbitrary callers.
router.get('/users/:id', asyncHandler(async (req, res) => {
  const r = await db.query('SELECT id, full_name, role FROM users WHERE id = $1', [req.params.id]);
  if (!r.rowCount) return res.status(404).json({ error: 'not found' });
  res.json(r.rows[0]);
}));

module.exports = router;
