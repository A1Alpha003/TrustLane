const router = require('express').Router();
const sanitizeHtml = require('sanitize-html');
const db = require('../db');
const { authenticate } = require('../middleware/auth');
const { asyncHandler, validateIds } = require('../http');
const { requireParty } = require('../access');

router.use(authenticate);
validateIds(router, 'contractId'); // FIX-AVAIL

// FIX-V08: store plain text, encode on output.
// Phase 3 stored sanitize-html's OUTPUT, which is HTML-entity-encoded ("1 < 2 & 3" was saved as
// "1 &lt; 2 &amp; 3"), so ordinary characters did not round-trip and any consumer that encoded again
// showed "&amp;lt;". Now markup is stripped (no tags or attributes survive) and the remaining text is
// decoded back to the raw characters before storage. Encoding happens on the way out: JSON responses
// carry `body` as plain text (render it with textContent / React text nodes, never innerHTML) plus
// `body_html`, an HTML-escaped copy for consumers that must insert into HTML. Helmet's CSP and nosniff
// (server.js) are the defence-in-depth layer.
function stripMarkup(raw) {
  const text = sanitizeHtml(raw, { allowedTags: [], allowedAttributes: {}, disallowedTagsMode: 'discard' });
  return text.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&');
}
const encodeHtml = (s) => String(s)
  .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
const present = (row) => ({ ...row, body_html: encodeHtml(row.body) });

router.get('/:contractId/messages', asyncHandler(async (req, res) => {
  // FIX-V03: parties and admins, via the shared helper. FIX-V05: an arbitrator may read the chat only if
  // assigned to a dispute on this contract (Phase 3 let every arbitrator read every contract's chat).
  const { side } = await requireParty(req.user, { contractId: req.params.contractId }, { allowRoles: ['admin', 'arbitrator'] });
  if (!side && req.user.role === 'arbitrator') {
    const a = await db.query(
      `SELECT 1 FROM disputes d JOIN milestones m ON m.id = d.milestone_id
        WHERE m.contract_id = $1 AND d.arbitrator_id = $2 LIMIT 1`, [req.params.contractId, req.user.sub]);
    if (!a.rowCount) return res.status(403).json({ error: 'you are not the arbitrator assigned to a dispute on this contract' });
  }
  const r = await db.query('SELECT * FROM messages WHERE contract_id = $1 ORDER BY id', [req.params.contractId]);
  res.json(r.rows.map(present));
}));

// FIX-V03: only the contract's client or freelancer may post into its chat (Phase 3 had no check at all,
// so any logged-in user could write into any contract's conversation).
router.post('/:contractId/messages', asyncHandler(async (req, res) => {
  const raw = req.body?.body;
  if (typeof raw !== 'string' || raw.length > 5000) return res.status(400).json({ error: 'body (string, max 5000 chars) required' });
  await requireParty(req.user, { contractId: req.params.contractId });
  const clean = stripMarkup(raw);
  if (!clean.trim()) return res.status(400).json({ error: 'message is empty after removing markup' });
  const r = await db.query('INSERT INTO messages(contract_id, sender_id, body) VALUES ($1,$2,$3) RETURNING *', [req.params.contractId, req.user.sub, clean]);
  res.status(201).json(present(r.rows[0]));
}));

module.exports = router;
