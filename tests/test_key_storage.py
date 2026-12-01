"""Tests for the key-storage hardening (review items 4-11)."""
import base64
import os
import sqlite3

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app import create_app
from database import db as dbm
from tests.test_webapp import FPW, PW, Base, sample
from vault_crypto import keys as vk

PII = "test-pii-key-not-real-0123456789abcdef"


class SharingFixture(Base):
    """alice owns secret.pdf; bob requests it; alice approves."""

    def share(self, expires=""):
        self.signup_login(self.c, "alice")
        self.upload(self.c, "secret.pdf", sample(".pdf", 2000), "document", "AES-GCM")
        self.b = self.app.test_client()
        self.signup_login(self.b, "bob")
        self.b.post("/sharing/request", data={"csrf_token": self.token(self.b, "/sharing"),
                                              "owner_username": "alice"})
        sr = self.rows("SELECT * FROM share_requests")[-1]
        f = self.rows("SELECT * FROM encrypted_files")[0]
        r = self.c.post(f"/sharing/approve/{sr['id']}", data={
            "csrf_token": self.token(self.c, f"/sharing/approve/{sr['id']}"),
            "file_id": f["id"], "file_password": FPW, "expires_in_days": expires})
        self.assertEqual(r.status_code, 200)
        return self.rows("SELECT * FROM shared_files")[-1]

    def recipient_decrypt(self, sf, key=None, pw=PW):
        return self.b.post(f"/sharing/decrypt/{sf['id']}", data={
            "csrf_token": self.token(self.b, "/sharing"),
            "encrypted_key": key if key is not None else sf["sharing_key_enc"],
            "account_password": pw})


# ---------------------------------------------------------------- item 4 ---
class KeySeparation(Base):
    def test_pii_key_required(self):
        old = os.environ.pop("PII_ENCRYPTION_KEY", None)
        try:
            cfg = dict(self.cfg, PII_ENCRYPTION_KEY="")
            with self.assertRaises(RuntimeError):
                create_app(cfg)
        finally:
            if old:
                os.environ["PII_ENCRYPTION_KEY"] = old

    def test_pii_key_must_differ_from_secret_key(self):
        cfg = dict(self.cfg, SECRET_KEY=PII)
        with self.assertRaises(RuntimeError):
            create_app(cfg)

    def test_subkeys_are_distinct(self):
        keys = {vk.pii_enc_key(PII), vk.pii_index_key(PII), vk.legacy_pii_key(PII)}
        self.assertEqual(len(keys), 3)

    def test_pii_stored_with_v2_key_id_and_field_binding(self):
        self.register(self.c, "alice", full_name="Alice Liddell")
        u = self.rows("SELECT * FROM users WHERE username='alice'")[0]
        for col in ("full_name", "email", "date_of_birth"):
            self.assertTrue(u[col].startswith("v2:"), col)
        self.assertEqual(vk.decrypt_pii(PII, u["full_name"], "full_name"), "Alice Liddell")
        # A ciphertext moved to another column fails (field name is the AAD)
        with self.assertRaises(Exception):
            vk.decrypt_pii(PII, u["full_name"], "email")

    def test_legacy_pii_rows_migrated_on_startup(self):
        legacy = vk.legacy_pii_key(PII)

        def v1(text):
            n = os.urandom(12)
            return base64.b64encode(n + AESGCM(legacy).encrypt(n, text.encode(), None)).decode()

        conn = sqlite3.connect(self.db)
        conn.execute("INSERT INTO users (username, password_hash, full_name, email, email_hash, date_of_birth) "
                     "VALUES ('old', 'x', ?, ?, 'stale', ?)", (v1("Old User"), v1("old@example.com"), v1("1980-01-01")))
        conn.commit(); conn.close()
        create_app(self.cfg)  # startup runs the migration
        u = self.rows("SELECT * FROM users WHERE username='old'")[0]
        self.assertTrue(u["email"].startswith("v2:"))
        self.assertEqual(vk.decrypt_pii(PII, u["email"], "email"), "old@example.com")
        self.assertEqual(u["email_hash"], vk.email_index(PII, "old@example.com"))
        # Re-registering with the same email is still blocked after migration
        r = self.register(self.c, "dupe", email="old@example.com")
        self.assertEqual(r.status_code, 400)


# ---------------------------------------------------------------- item 5 ---
class PasswordWrappedPrivateKey(SharingFixture):
    def test_private_key_wrapped_with_password_not_server_key(self):
        self.register(self.c, "alice")
        u = self.rows("SELECT public_key, private_key_enc FROM users WHERE username='alice'")[0]
        self.assertTrue(vk.is_password_wrapped(u["private_key_enc"]))
        self.assertNotIn("PRIVATE KEY", u["private_key_enc"])
        # The server's PII key cannot open it ...
        with self.assertRaises(Exception):
            vk.decrypt_pii(PII, u["private_key_enc"], "private_key")
        # ... a wrong password cannot ...
        with self.assertRaises(vk.KeyError_):
            vk.unwrap_private_key(u["private_key_enc"], "wrong-password", u["public_key"])
        # ... only the user's login password can.
        vk.unwrap_private_key(u["private_key_enc"], PW, u["public_key"])

    def test_recipient_needs_account_password(self):
        sf = self.share()
        r = self.recipient_decrypt(sf, pw="not-my-password")
        self.assertEqual(r.status_code, 302)
        self.assertIn("wrong account password", self.b.get("/sharing").get_data(as_text=True))
        self.assertEqual(self.recipient_decrypt(sf).status_code, 200)

    def test_legacy_server_encrypted_key_rewrapped_at_login(self):
        self.register(self.c, "carol")
        # Simulate the old format: private key encrypted with the (legacy) PII key.
        from app import _generate_rsa_keypair
        pub, priv = _generate_rsa_keypair()
        n = os.urandom(12)
        legacy = base64.b64encode(n + AESGCM(vk.legacy_pii_key(PII)).encrypt(n, priv.encode(), None)).decode()
        conn = sqlite3.connect(self.db)
        conn.execute("UPDATE users SET public_key=?, private_key_enc=? WHERE username='carol'", (pub, legacy))
        conn.commit(); conn.close()
        self.login(self.c, "carol")
        u = self.rows("SELECT public_key, private_key_enc FROM users WHERE username='carol'")[0]
        self.assertEqual(u["public_key"], pub)              # same key pair kept
        self.assertTrue(vk.is_password_wrapped(u["private_key_enc"]))
        vk.unwrap_private_key(u["private_key_enc"], PW, pub)


# ---------------------------------------------------------------- item 6 ---
class NoServerCopyOfSharingKey(SharingFixture):
    def test_sharing_key_stored_column_gone(self):
        cols = [r["name"] for r in self.rows("PRAGMA table_info(shared_files)")]
        self.assertNotIn("sharing_key_stored", cols)

    def test_old_database_column_dropped_by_migration(self):
        conn = dbm.connect(self.db)
        conn.execute("ALTER TABLE shared_files ADD COLUMN sharing_key_stored TEXT NOT NULL DEFAULT ''")
        conn.commit(); conn.close()
        dbm.init_db(self.db)
        cols = [r["name"] for r in self.rows("PRAGMA table_info(shared_files)")]
        self.assertNotIn("sharing_key_stored", cols)


# ---------------------------------------------------------------- item 7 ---
class Revocation(SharingFixture):
    def test_owner_can_revoke_and_ciphertext_is_wiped(self):
        sf = self.share()
        r = self.c.post(f"/sharing/revoke/{sf['id']}", data={"csrf_token": self.token(self.c, "/sharing")})
        self.assertEqual(r.status_code, 302)
        row = self.rows("SELECT * FROM shared_files")[0]
        self.assertTrue(row["revoked_at"])
        self.assertEqual(bytes(row["encrypted_content"]), b"")
        self.assertEqual(row["sharing_key_enc"], "")
        r = self.recipient_decrypt(sf)  # old key no longer works
        self.assertEqual(r.status_code, 302)
        self.assertIn("revoked or has expired", self.b.get("/sharing").get_data(as_text=True))

    def test_only_owner_can_revoke(self):
        sf = self.share()
        r = self.b.post(f"/sharing/revoke/{sf['id']}", data={"csrf_token": self.token(self.b, "/sharing")})
        self.assertEqual(r.status_code, 404)
        self.assertIsNone(self.rows("SELECT * FROM shared_files")[0]["revoked_at"])

    def test_expiry_is_recorded_and_enforced(self):
        sf = self.share(expires="7")
        self.assertTrue(sf["expires_at"])
        self.assertEqual(self.recipient_decrypt(sf).status_code, 200)
        conn = sqlite3.connect(self.db)
        conn.execute("UPDATE shared_files SET expires_at='2000-01-01T00:00:00Z'")
        conn.commit(); conn.close()
        self.assertEqual(self.recipient_decrypt(sf).status_code, 302)

    def test_invalid_expiry_rejected(self):
        self.signup_login(self.c, "alice")
        self.upload(self.c, "a.pdf", sample(".pdf"), "document")
        b = self.app.test_client(); self.signup_login(b, "bob")
        b.post("/sharing/request", data={"csrf_token": self.token(b, "/sharing"), "owner_username": "alice"})
        sr = self.rows("SELECT * FROM share_requests")[0]
        self.c.post(f"/sharing/approve/{sr['id']}", data={
            "csrf_token": self.token(self.c, f"/sharing/approve/{sr['id']}"),
            "file_id": 1, "file_password": FPW, "expires_in_days": "9999"})
        self.assertEqual(self.rows("SELECT * FROM shared_files"), [])


# ---------------------------------------------------------------- item 8 ---
class SharingAAD(SharingFixture):
    def test_blob_is_bound_to_its_share(self):
        sf = self.share()
        self.assertEqual(sf["format_version"], 2)
        u = self.rows("SELECT * FROM users WHERE username='bob'")[0]
        priv = vk.unwrap_private_key(u["private_key_enc"], PW, u["public_key"])
        from app import _rsa_decrypt
        key = _rsa_decrypt(priv, base64.b64decode(sf["sharing_key_enc"]))
        blob = bytes(sf["encrypted_content"])
        good = vk.sharing_aad(sf["owner_id"], sf["recipient_id"], sf["original_file_id"], sf["share_request_id"])
        vk.sharing_decrypt(key, blob, good)
        for bad in (vk.sharing_aad(sf["owner_id"], 99, sf["original_file_id"], sf["share_request_id"]),
                    vk.sharing_aad(sf["owner_id"], sf["recipient_id"], 99, sf["share_request_id"]), None):
            with self.assertRaises(Exception):
                vk.sharing_decrypt(key, blob, bad)

    def test_tampered_metadata_breaks_decryption(self):
        sf = self.share()
        conn = sqlite3.connect(self.db)
        conn.execute("UPDATE shared_files SET share_request_id = 999")  # FKs are off on this raw connection
        conn.commit(); conn.close()
        self.assertEqual(self.recipient_decrypt(sf).status_code, 302)


# ---------------------------------------------------------------- item 9 ---
class Fingerprints(SharingFixture):
    def test_fingerprint_format_and_display(self):
        sf = self.share()
        bob = self.rows("SELECT public_key FROM users WHERE username='bob'")[0]["public_key"]
        fp = vk.public_key_fingerprint(bob)
        self.assertRegex(fp, r"^([0-9A-F]{4}:){7}[0-9A-F]{4}$")
        self.assertIn(fp, self.b.get("/sharing").get_data(as_text=True))  # bob sees his own
        # alice sees bob's fingerprint on the approval page of a new request
        self.b.post("/sharing/request", data={"csrf_token": self.token(self.b, "/sharing"), "owner_username": "alice"})
        sr = self.rows("SELECT * FROM share_requests WHERE status='pending'")[0]
        self.assertIn(fp, self.c.get(f"/sharing/approve/{sr['id']}").get_data(as_text=True))


# --------------------------------------------------------------- item 10 ---
class ShareRequestRateLimit(Base):
    def test_rate_limited(self):
        self.signup_login(self.c, "alice")
        for i in range(12):
            self.register(self.app.test_client(), f"owner{i}")
        for i in range(12):
            self.c.post("/sharing/request", data={"csrf_token": self.token(self.c, "/sharing"),
                                                  "owner_username": f"owner{i}"})
        self.assertEqual(len(self.rows("SELECT * FROM share_requests")), 10)
        self.assertIn("Too many share requests", self.c.get("/sharing").get_data(as_text=True))
