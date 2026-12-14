PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS organizer_applications (
  id             TEXT PRIMARY KEY,
  account_id     INTEGER NOT NULL,
  display_name   TEXT NOT NULL,
  experience     TEXT NOT NULL DEFAULT '',
  portfolio_url  TEXT,
  evidence_urls  TEXT NOT NULL DEFAULT '[]',
  reason         TEXT NOT NULL,
  status         TEXT NOT NULL DEFAULT 'pending'
                 CHECK (status IN ('pending', 'approved', 'rejected', 'withdrawn', 'revoked')),
  reviewed_by    INTEGER,
  reviewed_at    TEXT,
  decision_note  TEXT,
  revoked_by     INTEGER,
  revoked_at     TEXT,
  created_at     TEXT NOT NULL,
  updated_at     TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS organizer_applications_one_pending
  ON organizer_applications (account_id)
  WHERE status = 'pending';

CREATE UNIQUE INDEX IF NOT EXISTS organizer_applications_one_approved
  ON organizer_applications (account_id)
  WHERE status = 'approved';

CREATE INDEX IF NOT EXISTS organizer_applications_status_created
  ON organizer_applications (status, created_at);

CREATE TABLE IF NOT EXISTS activity_applications (
  id               TEXT PRIMARY KEY,
  account_id       INTEGER NOT NULL,
  activity_type    TEXT NOT NULL
                   CHECK (activity_type IN ('event', 'tournament', 'environment', 'other')),
  title            TEXT NOT NULL,
  description      TEXT NOT NULL,
  scheduled_start  TEXT,
  scheduled_end    TEXT,
  details_json     TEXT NOT NULL DEFAULT '{}',
  status           TEXT NOT NULL DEFAULT 'pending'
                   CHECK (status IN ('pending', 'approved', 'rejected', 'withdrawn', 'revoked')),
  pending_slot     INTEGER CHECK (pending_slot IN (1, 2) OR pending_slot IS NULL),
  reviewed_by      INTEGER,
  reviewed_at      TEXT,
  decision_note    TEXT,
  revoked_by       INTEGER,
  revoked_at       TEXT,
  created_at       TEXT NOT NULL,
  updated_at       TEXT NOT NULL,
  CHECK (
    (status = 'pending' AND pending_slot IS NOT NULL)
    OR
    (status <> 'pending' AND pending_slot IS NULL)
  )
);

CREATE UNIQUE INDEX IF NOT EXISTS activity_applications_two_pending
  ON activity_applications (account_id, pending_slot)
  WHERE status = 'pending' AND pending_slot IS NOT NULL;

CREATE INDEX IF NOT EXISTS activity_applications_status_created
  ON activity_applications (status, created_at);
