#!/bin/bash
# Re-runs every Phase 2 attack (V01-V14, Chains A-C), the availability test and the legitimate flows
# against the HARDENED build, and rewrites poc/evidence_hardened.txt. Local, synthetic data only.
#
# Start from a fresh install:  docker compose -f docker-compose.hardened.yml down -v && \
#                              docker compose -f docker-compose.hardened.yml up --build
# The functional pass needs the QA rate-limit overrides on the API (the same documented trade-off as
# report section 7.1), e.g. in .env.hardened:
#   LOGIN_RATE_MAX=100000 WITHDRAW_RATE_MAX=100000 REGISTER_RATE_MAX=100000 FORGOT_RATE_MAX=100000 RESET_RATE_MAX=100000
# The V14 proof must be run against an API started WITHOUT those overrides:  bash poc/run_hardened.sh v14
#
# Needs Node 20+ and `npm install` in backend-hardened/ (the harness borrows its pg/jsonwebtoken modules).
set -e
cd "$(dirname "$0")/.."
API=${API:-http://localhost:4100}
DB=${DATABASE_URL:-postgres://trustlane:trustlane_dev@localhost:5433/trustlane}   # 5433 = hardened compose db
if [ "$1" = "v14" ]; then
  node poc/verify.js --build hardened --api "$API" --db "$DB" --only v14 --out poc/v14_rate_limit_proof.txt
else
  node poc/verify.js --build hardened --api "$API" --db "$DB" --out poc/evidence_hardened.txt
fi
