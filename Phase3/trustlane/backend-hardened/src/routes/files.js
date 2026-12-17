const router = require('express').Router();
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const { fromBuffer } = require('file-type');
const db = require('../db');
const { authenticate } = require('../middleware/auth');
const { asyncHandler, validateIds } = require('../http');
const { requireParty } = require('../access');

router.use(authenticate);
validateIds(router, 'id'); // FIX-AVAIL
const UP_DIR = path.join(__dirname, '..', '..', 'uploads');
if (!fs.existsSync(UP_DIR)) fs.mkdirSync(UP_DIR, { recursive: true });

// FIX-V11: memory storage first so we can sniff real magic bytes BEFORE ever writing to disk;
// a size cap via multer limits; the file is written under a random server-generated name only.
const ALLOWED = new Set(['image/png', 'image/jpeg', 'image/gif', 'application/pdf']);
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 10 * 1024 * 1024, files: 1 } });

// The server-side storage path is internal detail; it is never returned to clients.
const publicMeta = ({ stored_path, ...rest }) => rest;

router.post('/milestones/:id/files', upload.single('file'), asyncHandler(async (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'file required' });
  await requireParty(req.user, { milestoneId: req.params.id }, { allowRoles: ['admin'] }); // FIX-V03 (shared helper)
  const detected = await fromBuffer(req.file.buffer); // FIX-V11: real magic-byte sniffing, not the client's claimed MIME
  if (!detected || !ALLOWED.has(detected.mime)) return res.status(415).json({ error: 'file type not allowed' });
  const randomName = crypto.randomBytes(16).toString('hex') + '.' + detected.ext; // FIX-V11: no original filename, no path traversal possible
  const storedPath = path.join(UP_DIR, randomName);
  await fs.promises.writeFile(storedPath, req.file.buffer);
  const displayName = String(req.file.originalname).slice(0, 255);
  const r = await db.query('INSERT INTO files(milestone_id, uploader_id, original_name, stored_path, mime, size_bytes) VALUES ($1,$2,$3,$4,$5,$6) RETURNING *',
    [req.params.id, req.user.sub, displayName, storedPath, detected.mime, req.file.size]);
  res.status(201).json(publicMeta(r.rows[0]));
}));

async function loadFileForParty(req) {
  const r = await db.query('SELECT * FROM files WHERE id = $1', [req.params.id]);
  if (!r.rowCount) return null;
  // FIX-V03: ownership check before returning metadata or content.
  await requireParty(req.user, { milestoneId: r.rows[0].milestone_id }, { allowRoles: ['admin'] });
  return r.rows[0];
}

router.get('/:id/meta', asyncHandler(async (req, res) => {
  const f = await loadFileForParty(req);
  if (!f) return res.status(404).json({ error: 'not found' });
  res.json(publicMeta(f));
}));

router.get('/:id', asyncHandler(async (req, res) => {
  const f = await loadFileForParty(req);
  if (!f) return res.status(404).json({ error: 'not found' });
  res.setHeader('Content-Disposition', `attachment; filename="${f.original_name.replace(/[^a-zA-Z0-9._-]/g, '_')}"`); // FIX-V11: forced download, sanitised display name
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.type(f.mime || 'application/octet-stream');
  res.sendFile(f.stored_path, (err) => {
    if (err && !res.headersSent) res.status(404).json({ error: 'file content missing' });
  });
}));

module.exports = router;
