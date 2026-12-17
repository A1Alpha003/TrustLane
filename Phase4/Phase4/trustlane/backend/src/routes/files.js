const router = require('express').Router();
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const db = require('../db');
const { authenticate } = require('../middleware/auth');

router.use(authenticate);
const UP_DIR = path.join(__dirname, '..', '..', 'uploads');
if (!fs.existsSync(UP_DIR)) fs.mkdirSync(UP_DIR, { recursive: true });

// VULN-V11: original filename preserved (path traversal possible), no MIME/magic-byte check, no size limit,
// stored inside a web-servable directory.
const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, UP_DIR),
  filename: (req, file, cb) => cb(null, file.originalname)
});
const upload = multer({ storage });

router.post('/milestones/:id/files', upload.single('file'), async (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'file required' });
  const r = await db.query('INSERT INTO files(milestone_id, uploader_id, original_name, stored_path, mime, size_bytes) VALUES ($1,$2,$3,$4,$5,$6) RETURNING *',
    [req.params.id, req.user.sub, req.file.originalname, req.file.path, req.file.mimetype, req.file.size]);
  res.status(201).json(r.rows[0]);
});

// VULN-V03 (same BOLA family): no check that caller is a party to the milestone's contract
router.get('/:id/meta', async (req, res) => {
  const r = await db.query('SELECT * FROM files WHERE id = $1', [req.params.id]);
  if (!r.rowCount) return res.status(404).json({ error: 'not found' });
  res.json(r.rows[0]);
});

router.get('/:id', async (req, res) => {
  const r = await db.query('SELECT * FROM files WHERE id = $1', [req.params.id]);
  if (!r.rowCount) return res.status(404).json({ error: 'not found' });
  res.sendFile(r.rows[0].stored_path);
});

module.exports = router;
