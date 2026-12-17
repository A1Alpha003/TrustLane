const db = require('./db');
module.exports = async function audit(req, action, detail) {
  try {
    await db.query('INSERT INTO audit_log(user_id, action, detail, ip) VALUES ($1,$2,$3,$4)',
      [req.user ? Number(req.user.sub) : null, action, detail || '', req.ip]);
  } catch (e) { console.error('audit failed', e.message); }
};
