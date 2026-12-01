-- Assignment 3: signing identities (separate from the Assignment 2 sharing keys)
CREATE TABLE IF NOT EXISTS signing_keys (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    certificate_pem TEXT    NOT NULL,          -- public: X.509 certificate
    fingerprint     TEXT    NOT NULL UNIQUE,   -- SHA-256 of the DER certificate
    kdf_iterations  INTEGER NOT NULL,
    salt            BLOB    NOT NULL,
    iv              BLOB    NOT NULL,
    private_key_enc BLOB    NOT NULL,          -- AES-256-GCM under the owner's passphrase
    created_at      TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
    retired_at      TEXT                       -- set when replaced; private key is wiped
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_signing_active ON signing_keys(user_id) WHERE retired_at IS NULL;
