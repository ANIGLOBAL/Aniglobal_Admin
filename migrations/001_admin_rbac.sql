PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS admin_roles (
  role_code   TEXT PRIMARY KEY CHECK (role_code IN ('owner', 'admin', 'mod')),
  name        TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  rank        INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS admin_permissions (
  permission_code TEXT PRIMARY KEY,
  description     TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS admin_role_permissions (
  role_code       TEXT NOT NULL REFERENCES admin_roles(role_code) ON DELETE CASCADE,
  permission_code TEXT NOT NULL REFERENCES admin_permissions(permission_code) ON DELETE CASCADE,
  PRIMARY KEY (role_code, permission_code)
);

CREATE TABLE IF NOT EXISTS admin_assignments (
  id          TEXT PRIMARY KEY,
  account_id  INTEGER NOT NULL,
  role_code   TEXT NOT NULL REFERENCES admin_roles(role_code),
  scope_type  TEXT NOT NULL CHECK (scope_type IN ('global', 'platform', 'feature')),
  scope_id    TEXT NOT NULL,
  granted_by  INTEGER NOT NULL,
  granted_at  TEXT NOT NULL,
  revoked_at  TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS admin_assignments_active_unique
  ON admin_assignments (account_id, role_code, scope_type, scope_id)
  WHERE revoked_at IS NULL;

CREATE INDEX IF NOT EXISTS admin_assignments_account_active
  ON admin_assignments (account_id, revoked_at);

CREATE TABLE IF NOT EXISTS admin_invites (
  id          TEXT PRIMARY KEY,
  email       TEXT NOT NULL,
  role_code   TEXT NOT NULL,
  scope_type  TEXT NOT NULL CHECK (scope_type IN ('global', 'platform', 'feature')),
  scope_id    TEXT NOT NULL,
  token_hash  TEXT NOT NULL UNIQUE,
  invited_by  INTEGER NOT NULL,
  expires_at  TEXT NOT NULL,
  accepted_at TEXT,
  accepted_by INTEGER,
  created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS admin_audit_events (
  id                TEXT PRIMARY KEY,
  actor_account_id  INTEGER,
  action            TEXT NOT NULL,
  target_type       TEXT NOT NULL,
  target_id         TEXT,
  platform_id       TEXT,
  before_json       TEXT,
  after_json        TEXT,
  ip                TEXT,
  user_agent        TEXT,
  request_id        TEXT,
  created_at        TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS admin_audit_events_created
  ON admin_audit_events (created_at DESC);

CREATE INDEX IF NOT EXISTS admin_audit_events_actor
  ON admin_audit_events (actor_account_id, created_at DESC);

CREATE TABLE IF NOT EXISTS platforms (
  id          TEXT PRIMARY KEY,
  slug        TEXT NOT NULL UNIQUE,
  name        TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  link        TEXT NOT NULL,
  status      TEXT NOT NULL CHECK (status IN ('on-going', 'closed', 'on-the-air')),
  sort_order  INTEGER NOT NULL DEFAULT 0,
  created_at  TEXT NOT NULL,
  updated_at  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS platforms_status_sort
  ON platforms (status, sort_order, name);

INSERT OR IGNORE INTO admin_roles (role_code, name, description, rank) VALUES
  ('owner', 'Owner', 'Toan quyen he sinh thai', 100),
  ('admin', 'Admin', 'Quan tri theo scope duoc cap', 50),
  ('mod', 'Mod', 'Kiem duyet va ho tro theo scope duoc cap', 10);

INSERT OR IGNORE INTO admin_permissions (permission_code, description) VALUES
  ('platform.view', 'Xem nen tang'),
  ('platform.create', 'Tao nen tang'),
  ('platform.edit', 'Sua nen tang'),
  ('platform.delete', 'Xoa nen tang'),
  ('account.view', 'Xem tai khoan'),
  ('account.suspend', 'Khoa tai khoan'),
  ('account.restore', 'Mo khoa tai khoan'),
  ('staff.view', 'Xem nhan su'),
  ('staff.invite', 'Moi nhan su'),
  ('staff.assign_role', 'Gan vai tro'),
  ('staff.revoke', 'Thu hoi vai tro'),
  ('content.view', 'Xem noi dung'),
  ('content.remove', 'Go noi dung'),
  ('content.restore', 'Phuc hoi noi dung'),
  ('event.create', 'Tao su kien noi bo'),
  ('event.edit', 'Sua su kien noi bo'),
  ('event.close', 'Dong su kien noi bo'),
  ('application.view', 'Xem don'),
  ('application.review', 'Duyet don'),
  ('application.revoke', 'Thu hoi don'),
  ('system.view', 'Xem he thong'),
  ('system.configure', 'Cau hinh he thong'),
  ('audit.view', 'Xem audit');

INSERT OR IGNORE INTO admin_role_permissions (role_code, permission_code)
SELECT 'owner', permission_code FROM admin_permissions;

INSERT OR IGNORE INTO admin_role_permissions (role_code, permission_code) VALUES
  ('admin', 'platform.view'),
  ('admin', 'account.view'),
  ('admin', 'application.view'),
  ('admin', 'application.review'),
  ('admin', 'content.view'),
  ('admin', 'content.remove'),
  ('admin', 'content.restore'),
  ('admin', 'event.create'),
  ('admin', 'event.edit'),
  ('admin', 'event.close'),
  ('admin', 'audit.view'),
  ('mod', 'platform.view'),
  ('mod', 'application.view'),
  ('mod', 'content.view');

INSERT OR IGNORE INTO platforms
  (id, slug, name, description, link, status, sort_order, created_at, updated_at)
VALUES
  ('nova', 'nova', 'Nova', 'Du an Nova', 'https://aniglobal.github.io/', 'on-going', 10, '2026-12-13T00:00:00.000Z', '2026-12-13T00:00:00.000Z'),
  ('stocklab', 'stocklab', 'StockLab', 'Thi truong mo phong', 'https://aniglobal.github.io/', 'on-going', 20, '2026-12-13T00:00:00.000Z', '2026-12-13T00:00:00.000Z'),
  ('unitedchat', 'unitedchat', 'UnitedChat', 'Nen tang tro chuyen', 'https://aniglobal.github.io/UnitedChat/', 'on-going', 30, '2026-12-13T00:00:00.000Z', '2026-12-13T00:00:00.000Z'),
  ('formtext', 'formtext', 'FormText', 'Nen tang bieu mau va noi dung', 'https://aniglobal.github.io/', 'on-going', 40, '2026-12-13T00:00:00.000Z', '2026-12-13T00:00:00.000Z'),
  ('linksite', 'linksite', 'LinkSite', 'Trang ca nhan va lien ket', 'https://aniglobal.github.io/', 'on-going', 50, '2026-12-13T00:00:00.000Z', '2026-12-13T00:00:00.000Z'),
  ('aniviet', 'aniviet', 'ANIVIET', 'Anime, manga va van hoa Nhat Ban', 'https://aniglobal.github.io/', 'on-going', 60, '2026-12-13T00:00:00.000Z', '2026-12-13T00:00:00.000Z');
