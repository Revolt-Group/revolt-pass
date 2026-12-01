-- =====================================================================
-- D1 SCHEMA: REVOLT PASS DATABASE (schema.sql)
-- Version: 1.0.0
-- Engine: Cloudflare D1 (SQLite Serverless)
-- =====================================================================

PRAGMA foreign_keys = ON;

-- Users Table
-- Existing D1 instances upgrading to v2.5.1 should run:
--   ALTER TABLE users ADD COLUMN auth_verifier_hash TEXT DEFAULT NULL;
--   ALTER TABLE users ADD COLUMN wrapped_ecdh_private_key TEXT DEFAULT NULL;
--   ALTER TABLE users ADD COLUMN duress_envelope TEXT DEFAULT NULL;
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,                       -- Prefix 'usr_' + UUID v4
    username TEXT NOT NULL COLLATE NOCASE,     -- Case-insensitive for login lookup
    kdf_salt TEXT NOT NULL,                    -- 16 bytes in Base64 format
    kdf_algorithm TEXT NOT NULL DEFAULT 'pbkdf2', -- 'pbkdf2' | 'argon2id'
    auth_verifier_hash TEXT DEFAULT NULL,      -- SHA-256 hex of HKDF-derived auth_key (v2.5.1 / ADR-020)
    passkey_credential_id TEXT,                -- Optional FIDO2 credential ID
    ecdh_public_key TEXT DEFAULT NULL,         -- Base64 SPKI ECDH P-384 public key (v2.5 / ADR-014)
    wrapped_ecdh_private_key TEXT DEFAULT NULL, -- JSON { encrypted_private_key, private_key_iv } wrapped under MasterKey (v2.5.1)
    duress_envelope TEXT DEFAULT NULL,         -- Constant 16,400-byte Duress/Chaff envelope JSON (v2.5.1 / ADR-019)
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    updated_at INTEGER NOT NULL DEFAULT (unixepoch()),
    CONSTRAINT uq_users_username UNIQUE (username)
);

-- Fast lookup index for login queries
CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);

-- Encrypted Vaults Table (Zero-Knowledge)
CREATE TABLE IF NOT EXISTS vaults (
    user_id TEXT PRIMARY KEY,                  -- Strict 1:1 relationship per user
    encrypted_blob TEXT NOT NULL,              -- Ciphertext in Base64
    iv TEXT NOT NULL,                          -- Initialization Vector (12 bytes Base64)
    version INTEGER NOT NULL DEFAULT 1,        -- Optimistic concurrency control version
    updated_at INTEGER NOT NULL DEFAULT (unixepoch()),
    CONSTRAINT fk_vaults_user FOREIGN KEY (user_id) 
        REFERENCES users(id) ON DELETE CASCADE
);

-- Versioning index for sync audit and concurrency verification
CREATE INDEX IF NOT EXISTS idx_vaults_user_version ON vaults(user_id, version);

-- Synchronization Audit Log Table (Lightweight log rotation)
CREATE TABLE IF NOT EXISTS sync_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT NOT NULL,
    action TEXT NOT NULL,                      -- 'REGISTER', 'SYNC_PULL', 'SYNC_PUSH'
    client_version INTEGER,
    server_version INTEGER,
    ip_country TEXT,                           -- Derived from cf.country (no personal IP stored)
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    CONSTRAINT fk_synclogs_user FOREIGN KEY (user_id) 
        REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_synclogs_user_created ON sync_logs(user_id, created_at DESC);

-- =====================================================================
-- SESSIONS & DEVICE REGISTRY (v1.1)
-- =====================================================================

-- Active Sessions Table
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,                       -- Prefix 'ses_' + UUID v4
    user_id TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,           -- SHA-256 hash of client session token
    prev_token_hash TEXT,                      -- Previous token hash allowed during sliding rotation window
    device_name TEXT NOT NULL,                 -- e.g. "Windows 11 · Chrome", "iPhone · Safari"
    user_agent TEXT,
    ip_country TEXT,                           -- Derived from cf.country
    last_active_at INTEGER NOT NULL DEFAULT (unixepoch()),
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    expires_at INTEGER NOT NULL,               -- Session expiration unixepoch timestamp
    is_revoked INTEGER DEFAULT 0,              -- 0 = active, 1 = revoked
    CONSTRAINT fk_sessions_user FOREIGN KEY (user_id) 
        REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id, is_revoked, expires_at);
CREATE INDEX IF NOT EXISTS idx_sessions_token_hash ON sessions(token_hash);
CREATE INDEX IF NOT EXISTS idx_sessions_prev_token_hash ON sessions(prev_token_hash);


-- Passkeys Registry Table
CREATE TABLE IF NOT EXISTS passkeys (
    id TEXT PRIMARY KEY,                       -- Credential ID in Base64URL
    user_id TEXT NOT NULL,
    name TEXT NOT NULL,                        -- User-defined label, e.g. "Windows Hello (PC Personal)"
    device_name TEXT,                          -- Human-readable device string
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    last_used_at INTEGER,
    is_revoked INTEGER DEFAULT 0,              -- 0 = active, 1 = revoked
    CONSTRAINT fk_passkeys_user FOREIGN KEY (user_id) 
        REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_passkeys_user ON passkeys(user_id, is_revoked);

-- Security Event Audit Logs Table
CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT NOT NULL,
    event_type TEXT NOT NULL,                  -- 'LOGIN', 'REGISTER', 'VAULT_SYNC', 'SESSION_REVOKED', 'PASSKEY_ADDED', 'PASSKEY_REVOKED'
    device_name TEXT,
    ip_country TEXT,
    metadata TEXT,                             -- Contextual JSON payload
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    CONSTRAINT fk_audit_user FOREIGN KEY (user_id) 
        REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_audit_user_created ON audit_logs(user_id, created_at DESC);

-- =====================================================================
-- PROACTIVE SECURITY ALERTS & NOTIFICATIONS (v1.5)
-- =====================================================================

-- Web Push Subscriptions Table (Zero-Knowledge, Zero-Cost)
CREATE TABLE IF NOT EXISTS push_subscriptions (
    id TEXT PRIMARY KEY,                       -- Prefix 'sub_' + UUID v4
    user_id TEXT NOT NULL,
    endpoint TEXT NOT NULL UNIQUE,             -- Browser push service endpoint
    p256dh TEXT NOT NULL,                      -- Client P-256 public key (Base64URL)
    auth TEXT NOT NULL,                        -- Client auth secret (Base64URL)
    user_agent TEXT,
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    CONSTRAINT fk_push_user FOREIGN KEY (user_id) 
        REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_push_user ON push_subscriptions(user_id);

-- User Notification Preferences & BYOK Email Config
CREATE TABLE IF NOT EXISTS user_notification_settings (
    user_id TEXT PRIMARY KEY,
    push_enabled INTEGER NOT NULL DEFAULT 1,
    email_enabled INTEGER NOT NULL DEFAULT 0,
    email_provider TEXT NOT NULL DEFAULT 'resend',  -- 'resend' | 'cloudflare'
    resend_api_key TEXT,                            -- BYOK user API key
    resend_from_email TEXT,                         -- e.g. "onboarding@resend.dev" or custom domain
    destination_email TEXT,                         -- Email address where alerts arrive
    notify_new_country INTEGER NOT NULL DEFAULT 1,
    notify_new_session INTEGER NOT NULL DEFAULT 1,
    notify_passkey_added INTEGER NOT NULL DEFAULT 1,
    notify_session_revoked INTEGER NOT NULL DEFAULT 1,
    updated_at INTEGER NOT NULL DEFAULT (unixepoch()),
    CONSTRAINT fk_notif_user FOREIGN KEY (user_id) 
        REFERENCES users(id) ON DELETE CASCADE
);

-- Global Application Settings (Persistent VAPID Keypair storage, etc.)
CREATE TABLE IF NOT EXISTS app_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at INTEGER NOT NULL DEFAULT (unixepoch())
);

-- =====================================================================
-- VAULT SNAPSHOTS & ORGANIZATIONAL FOLDERS (v2.0)
-- =====================================================================

-- Vault Snapshots for Rollback & Disaster Recovery (Rotating max 5 per user)
CREATE TABLE IF NOT EXISTS vault_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT NOT NULL,
    encrypted_blob TEXT NOT NULL,
    iv TEXT NOT NULL,
    vault_version INTEGER NOT NULL,
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    CONSTRAINT fk_snapshots_user FOREIGN KEY (user_id) 
        REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_snapshots_user ON vault_snapshots(user_id, created_at DESC);

-- Organizational Folders
CREATE TABLE IF NOT EXISTS folders (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    encrypted_name TEXT NOT NULL,
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    CONSTRAINT fk_folders_user FOREIGN KEY (user_id) 
        REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_folders_user ON folders(user_id);

-- =====================================================================
-- SECURE ITEM SHARING — ECDH P-384 + ECIES (v2.5 / ADR-014)
-- =====================================================================

CREATE TABLE IF NOT EXISTS shared_items (
    id TEXT PRIMARY KEY,                       -- Prefix 'shi_' + UUID v4
    owner_user_id TEXT NOT NULL,               -- Item owner user ID
    recipient_user_id TEXT NOT NULL,           -- Recipient user ID
    source_item_id TEXT NOT NULL,              -- Original item ID in owner's vault
    encrypted_item TEXT NOT NULL,              -- Payload encrypted with ItemKey (AES-256-GCM)
    item_iv TEXT NOT NULL,                     -- 12-byte IV of item in Base64
    encrypted_item_key TEXT NOT NULL,          -- ItemKey wrapped with WrappingKey (ECDH + HKDF)
    key_iv TEXT NOT NULL,                      -- 12-byte IV of wrapped key in Base64
    permissions TEXT NOT NULL DEFAULT 'read' CHECK(permissions IN ('read', 'write')),
    version INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    updated_at INTEGER NOT NULL DEFAULT (unixepoch()),
    revoked_at INTEGER DEFAULT NULL,
    CONSTRAINT fk_shared_owner FOREIGN KEY (owner_user_id)
        REFERENCES users(id) ON DELETE CASCADE,
    CONSTRAINT fk_shared_recipient FOREIGN KEY (recipient_user_id)
        REFERENCES users(id) ON DELETE CASCADE,
    CONSTRAINT uq_shared_owner_recipient_item UNIQUE (owner_user_id, recipient_user_id, source_item_id)
);

CREATE INDEX IF NOT EXISTS idx_shared_recipient_active ON shared_items(recipient_user_id, revoked_at);
CREATE INDEX IF NOT EXISTS idx_shared_owner ON shared_items(owner_user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_shared_source ON shared_items(source_item_id);



