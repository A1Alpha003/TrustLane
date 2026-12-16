const express = require('express');
const cors = require('cors');
const cfg = require('./config');

const app = express();
// VULN-V10: reflects any Origin and allows credentials - a credentialed cross-origin read is possible
app.use(cors({ origin: true, credentials: true }));
app.use(express.json());

app.get('/health', (req, res) => res.json({ ok: true, build: 'vulnerable-complete' }));
app.use('/api/v1/auth', require('./routes/auth'));
app.use('/api/v1', require('./routes/users'));
app.use('/api/v1/jobs', require('./routes/jobs'));
app.use('/api/v1', require('./routes/contracts'));
app.use('/api/v1/agencies', require('./routes/agencies'));
app.use('/api/v1/wallet', require('./routes/wallet'));
app.use('/api/v1/files', require('./routes/files'));
app.use('/api/v1/disputes', require('./routes/disputes'));
app.use('/api/v1/contracts', require('./routes/messages'));
app.use('/api/v1/admin', require('./routes/admin'));

app.use((err, req, res, next) => {      // VULN: verbose errors (stack trace returned to client)
  console.error(err);
  res.status(500).json({ error: err.message, stack: err.stack });
});

app.listen(cfg.port, () => console.log(`TrustLane API (vulnerable, complete) on :${cfg.port}`));
