-- TrustLane HARDENED build: schema changes on top of db/schema.sql.
-- Loaded ONLY by docker-compose.hardened.yml (as 02-hardened.sql, after 01-schema.sql).
-- db/schema.sql stays shared with the vulnerable build and is deliberately left unchanged, so the
-- vulnerable build still reproduces V13 for the before/after comparison. Idempotent: safe to re-run.

-- FIX-V13: one redemption per (promo, user), enforced by the database. The API maps the unique
-- violation (SQLSTATE 23505) to HTTP 409. Phase 3 described this constraint but never shipped it.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'promo_redemptions_promo_user_uniq') THEN
    ALTER TABLE promo_redemptions ADD CONSTRAINT promo_redemptions_promo_user_uniq UNIQUE (promo_id, user_id);
  END IF;
END $$;

-- FIX-V01: refresh tokens expire. The API sets expires_at = now() + JWT_REFRESH_TTL on every insert and
-- /auth/refresh only accepts rows where expires_at > now(). The default only covers rows written by
-- anything other than the API.
ALTER TABLE refresh_tokens ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ NOT NULL DEFAULT (now() + interval '30 days');
CREATE INDEX IF NOT EXISTS refresh_tokens_user_idx ON refresh_tokens(user_id);

-- FIX-V12: balances can never go negative, whatever code path writes them.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'wallets_balance_nonneg') THEN
    ALTER TABLE wallets ADD CONSTRAINT wallets_balance_nonneg CHECK (balance_cents >= 0);
  END IF;
END $$;
