// FIX-V01: the secret MUST come from the environment; there is no insecure hardcoded fallback.
// If it is missing or looks weak (<32 chars), refuse to start rather than run with a guessable key.
const secret = process.env.JWT_SECRET;
if (!secret || secret.length < 32) {
  console.error('FATAL: JWT_SECRET is missing or too short (need >=32 random chars). Refusing to start.');
  process.exit(1);
}

// FIX-V01: JWT_REFRESH_TTL is now actually enforced. It is parsed once into seconds so the same value
// drives refresh_tokens.expires_at. Accepts the jsonwebtoken style: "30d", "12h", "15m", "90s" or a
// bare number of seconds. An unparseable value stops startup instead of silently meaning "never expires".
function ttlSeconds(value, name) {
  const m = /^\s*(\d+)\s*([smhd]?)\s*$/i.exec(String(value));
  const mult = { '': 1, s: 1, m: 60, h: 3600, d: 86400 };
  if (!m || Number(m[1]) <= 0) {
    console.error(`FATAL: ${name}="${value}" is not a valid duration (e.g. 30d, 12h, 15m). Refusing to start.`);
    process.exit(1);
  }
  return Number(m[1]) * mult[m[2].toLowerCase()];
}
const refreshTtl = process.env.JWT_REFRESH_TTL || '30d';

module.exports = {
  port: process.env.PORT || 4000,
  databaseUrl: process.env.DATABASE_URL || 'postgres://trustlane:trustlane_dev@localhost:5432/trustlane',
  jwtSecret: secret,
  accessTtl: process.env.JWT_ACCESS_TTL || '15m',   // FIX-V01: short-lived access token
  refreshTtl,
  refreshTtlSeconds: ttlSeconds(refreshTtl, 'JWT_REFRESH_TTL')
};
