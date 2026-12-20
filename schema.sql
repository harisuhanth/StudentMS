-- StudentMS database foundation.
-- Run only after creating a PostgreSQL database.
-- Account and marketplace tables will be added in later stages.

CREATE TABLE IF NOT EXISTS app_health_check (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  checked_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
