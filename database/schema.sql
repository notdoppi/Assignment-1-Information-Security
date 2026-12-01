-- Encrypted bytes live INSIDE the database (BLOB). Only ciphertext is stored.
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name     TEXT    NOT NULL DEFAULT '',            -- encrypted (AES-GCM, PII subkey, key ID 'v2:')
    email         TEXT    NOT NULL DEFAULT '',            -- encrypted; email_hash stores HMAC for uniqueness
    email_hash    TEXT    NOT NULL DEFAULT '',            -- HMAC-SHA256 of normalised email ('' for legacy)
    date_of_birth TEXT    NOT NULL DEFAULT '',            -- encrypted
    username      TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT    NOT NULL,          -- Werkzeug salted hash, never the password
    public_key    TEXT    NOT NULL DEFAULT '',            -- RSA-2048 public key PEM (for sharing)
    private_key_enc TEXT  NOT NULL DEFAULT '',            -- RSA private key wrapped with a KEK derived from the
                                                          -- user's login password (pwkek-v1$iter$salt$blob)
    created_at    TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);
CREATE TABLE IF NOT EXISTS encrypted_files (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id           INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    group_id          TEXT,                  -- shared by the 3 copies of an "ALL" upload
    original_filename TEXT    NOT NULL,
    category          TEXT    NOT NULL CHECK (category IN ('id_card','document','video')),
    mime_type         TEXT    NOT NULL,
    algorithm         TEXT    NOT NULL,      -- e.g. AES-CBC, DES-CBC, RC4
    kdf               TEXT    NOT NULL DEFAULT 'PBKDF2-HMAC-SHA256',
    kdf_iterations    INTEGER NOT NULL,
    salt              BLOB    NOT NULL,
    iv                BLOB    NOT NULL,      -- empty for RC4
    mac               BLOB    NOT NULL,      -- HMAC-SHA256 tag (empty for AES-GCM)
    plaintext_size    INTEGER NOT NULL,
    ciphertext_size   INTEGER NOT NULL,
    ciphertext        BLOB    NOT NULL,
    uploaded_at       TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);
CREATE INDEX IF NOT EXISTS idx_files_user ON encrypted_files(user_id);

-- ═══════════════ Assignment 2: Data Sharing ═══════════════
CREATE TABLE IF NOT EXISTS share_requests (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    requester_id  INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    owner_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    message       TEXT    NOT NULL DEFAULT '',
    status        TEXT    NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected')),
    created_at    TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
    responded_at  TEXT
);
CREATE INDEX IF NOT EXISTS idx_share_req_owner ON share_requests(owner_id);
CREATE INDEX IF NOT EXISTS idx_share_req_requester ON share_requests(requester_id);

CREATE TABLE IF NOT EXISTS shared_files (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    share_request_id  INTEGER NOT NULL REFERENCES share_requests(id) ON DELETE CASCADE,
    owner_id          INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    recipient_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    original_file_id  INTEGER NOT NULL REFERENCES encrypted_files(id) ON DELETE CASCADE,
    original_filename TEXT    NOT NULL,
    mime_type         TEXT    NOT NULL,
    category          TEXT    NOT NULL,
    sharing_key_enc   TEXT    NOT NULL,       -- sharing key encrypted with recipient RSA pub key (base64)
    encrypted_content BLOB   NOT NULL,        -- file re-encrypted with AES-256-GCM sharing key (nonce||ct)
    plaintext_size    INTEGER NOT NULL,
    format_version    INTEGER NOT NULL DEFAULT 2,  -- 2 = GCM blob bound to owner|recipient|file|request (AAD)
    expires_at        TEXT,                   -- optional UTC expiry (ISO 8601); NULL = no expiry
    revoked_at        TEXT,                   -- set when the owner revokes; ciphertext and key are wiped
    created_at        TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);
CREATE INDEX IF NOT EXISTS idx_shared_recipient ON shared_files(recipient_id);
CREATE INDEX IF NOT EXISTS idx_shared_owner ON shared_files(owner_id);
