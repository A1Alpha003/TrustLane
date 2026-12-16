const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const cfg = require('./config');
const { httpError } = require('./http');

const app = express();
app.disable('x-powered-by');

// FIX-V08 (defence in depth): security headers on every response. This is a JSON API, so the
// Content-Security-Policy is deny-everything: even if a response body were ever rendered as HTML
// (e.g. a downloaded file opened in the browser) no script, frame, form or plugin could load.
app.use(helmet({
  contentSecurityPolicy: {
    useDefaults: false,
    directives: {
      defaultSrc: ["'none'"],
      frameAncestors: ["'none'"],
      baseUri: ["'none'"],
      formAction: ["'none'"]
    }
  },
  crossOriginResourcePolicy: { policy: 'same-site' }
}));

// FIX-V10: strict origin allow-list instead of reflecting any Origin. Credentials are only ever sent
// back to an origin on this explicit list, closing the credentialed cross-origin read.
// A disallowed Origin is now refused with HTTP 403 (Phase 3 threw a plain Error, which surfaced as 500).
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || 'http://localhost:5173').split(',').map((s) => s.trim());
app.use(cors({
  origin: (origin, cb) => {
    if (!origin || ALLOWED_ORIGINS.includes(origin)) return cb(null, true);
    return cb(httpError(403, 'origin not allowed by CORS policy'));
  },
  credentials: true
}));
// FIX-V09: requiring this custom header on state-changing requests is a lightweight CSRF defence -
// a cross-site <form> POST or simple fetch from another origin cannot set custom headers, and the
// strict CORS policy above also blocks a credentialed fetch() from any non-allow-listed origin.
app.use((req, res, next) => {
  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method) && req.path !== '/api/v1/auth/login' && req.path !== '/api/v1/auth/register') {
    if (req.headers['x-requested-with'] !== 'TrustLaneApp') {
      return res.status(403).json({ error: 'missing anti-CSRF header' });
    }
  }
  next();
});
app.use(express.json({ limit: '100kb' }));

app.get('/health', (req, res) => res.json({ ok: true, build: 'hardened' }));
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

app.use((req, res) => res.status(404).json({ error: 'not found' }));

// FIX: generic error responses - no stack trace or internal error detail ever reaches the client.
// FIX-AVAIL: every async handler now forwards its errors here (see http.js), so a bad request
// produces a 4xx/5xx response instead of terminating the process.
app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);
  // Errors we raised on purpose (HttpError) and body-parser errors carry a safe status and message.
  if (err.expose && Number.isInteger(err.status) && err.status >= 400 && err.status < 500) {
    const msg = err.type === 'entity.parse.failed' ? 'malformed JSON body' : err.message;
    return res.status(err.status).json({ error: msg });
  }
  // FIX-V11: upload limit violations (file too large, extra files/fields) are client errors, not 500s.
  if (err.name === 'MulterError') {
    return res.status(err.code === 'LIMIT_FILE_SIZE' ? 413 : 400).json({ error: err.code === 'LIMIT_FILE_SIZE' ? 'file too large (max 10 MB)' : 'invalid upload' });
  }
  // Postgres input errors that slipped past validation (bad text->int cast, out of range number,
  // string too long) are the client's fault: 400, not 500, and no driver text is leaked.
  if (['22P02', '22003', '22001', '22007', '22008'].includes(err.code)) {
    return res.status(400).json({ error: 'invalid input' });
  }
  console.error(err);
  res.status(500).json({ error: 'internal server error' });
});

// FIX-AVAIL: last-resort guard. A rejection that somehow escapes a handler is logged instead of
// killing the process (Node's default for unhandled rejections is to exit).
process.on('unhandledRejection', (reason) => console.error('unhandledRejection (request not crashed process):', reason));

app.listen(cfg.port, () => console.log(`TrustLane API (hardened) on :${cfg.port}`));
