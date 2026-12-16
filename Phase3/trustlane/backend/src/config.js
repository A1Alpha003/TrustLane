module.exports = {
  port: process.env.PORT || 4000,
  databaseUrl: process.env.DATABASE_URL || 'postgres://trustlane:trustlane_dev@localhost:5432/trustlane',
  jwtSecret: process.env.JWT_SECRET || 'trustlane123',   // VULN-V01: weak, guessable secret
  accessTtl: process.env.JWT_ACCESS_TTL || '1h',
  refreshTtl: process.env.JWT_REFRESH_TTL || '30d'
};
