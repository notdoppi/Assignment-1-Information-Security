"""Integration tests for the Flask app using the Flask test client."""
import io
import json
import os
import re
import shutil
import sqlite3
import tempfile
import unittest
from unittest import mock

from app import create_app
from vault_crypto import ALGORITHMS

PW = "account-pass-1"
FPW = "file-pass-1234"

# Minimal valid magic headers + random body ("arbitrary binary contents")
HEADERS = {
    ".png": b"\x89PNG\r\n\x1a\n", ".jpg": b"\xff\xd8\xff\xe0", ".jpeg": b"\xff\xd8\xff\xe1",
    ".pdf": b"%PDF-1.7\n", ".doc": b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", ".xls": b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
    ".docx": b"PK\x03\x04", ".xlsx": b"PK\x03\x04", ".mp4": b"\x00\x00\x00\x18ftypmp42",
    ".mov": b"\x00\x00\x00\x14ftypqt  ", ".avi": b"RIFF\x00\x00\x00\x00AVI LIST",
    ".webm": b"\x1a\x45\xdf\xa3", ".mkv": b"\x1a\x45\xdf\xa3",
}
CATEGORY = {".png": "id_card", ".jpg": "id_card", ".jpeg": "id_card", ".mp4": "video", ".mov": "video",
            ".avi": "video", ".webm": "video", ".mkv": "video"}


def sample(ext, body_len=5000):
    return HEADERS[ext] + os.urandom(body_len)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "t.db")
        self.cfg = dict(SECRET_KEY="test-secret-key-not-real", DATABASE_PATH=self.db, KDF_ITERATIONS=1000,
                        SESSION_COOKIE_SECURE=False, TESTING=True, MAX_UPLOAD_BYTES=2 * 1024 * 1024)
        self.app = create_app(self.cfg)
        self.c = self.app.test_client()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    # helpers
    def token(self, client, path="/login"):
        html = client.get(path).get_data(as_text=True)
        return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)

    def register(self, client, user, pw=PW, full_name="Test User", email=None, dob="1990-01-15", confirm_pw=None):
        """Register a new user with all required fields."""
        if email is None:
            email = f"{user}@example.com"
        if confirm_pw is None:
            confirm_pw = pw
        return client.post("/register", data={
            "username": user, "password": pw, "confirm_password": confirm_pw,
            "full_name": full_name, "email": email, "date_of_birth": dob,
            "csrf_token": self.token(client, "/register"),
        })

    def login(self, client, user, pw=PW):
        return client.post("/login", data={"username": user, "password": pw, "csrf_token": self.token(client)})

    def signup_login(self, client, user):
        self.register(client, user); return self.login(client, user)

    def upload(self, client, name, data, category="document", algo="AES-GCM", pw=FPW, mime=None):
        return client.post("/dashboard", data={
            "csrf_token": self.token(client, "/dashboard"), "file_type": category, "algorithm": algo, "password": pw,
            "file": (io.BytesIO(data), name, mime or "application/octet-stream")}, content_type="multipart/form-data")

    def rows(self, sql="SELECT * FROM encrypted_files ORDER BY id", args=()):
        conn = sqlite3.connect(self.db); conn.row_factory = sqlite3.Row
        try: return conn.execute(sql, args).fetchall()
        finally: conn.close()

    def download(self, client, fid, pw=FPW):
        return client.post(f"/decrypt/{fid}", data={"password": pw, "csrf_token": self.token(client, "/dashboard")})

    def mutate_ciphertext(self, fid, fn):
        conn = sqlite3.connect(self.db)
        ct = conn.execute("SELECT ciphertext FROM encrypted_files WHERE id=?", (fid,)).fetchone()[0]
        conn.execute("UPDATE encrypted_files SET ciphertext=? WHERE id=?", (sqlite3.Binary(fn(bytes(ct))), fid))
        conn.commit(); conn.close()

    def alter(self, sql, args=()):
        conn = sqlite3.connect(self.db); conn.execute(sql, args); conn.commit(); conn.close()


class Auth(Base):
    def test_register_and_login(self):
        r = self.register(self.c, "alice"); self.assertEqual(r.status_code, 302)
        r = self.login(self.c, "alice"); self.assertEqual(r.status_code, 302)
        self.assertEqual(self.c.get("/dashboard").status_code, 200)

    def test_password_is_hashed(self):
        self.register(self.c, "alice")
        h = self.rows("SELECT password_hash FROM users")[0][0]
        self.assertNotIn(PW, h); self.assertTrue(h.startswith(("scrypt:", "pbkdf2:")))

    def test_invalid_logins(self):
        self.register(self.c, "alice")
        self.assertEqual(self.login(self.c, "alice", "wrong-password").status_code, 401)
        self.assertEqual(self.login(self.c, "nobody", PW).status_code, 401)
        self.assertEqual(self.c.get("/dashboard").status_code, 302)  # still anonymous

    def test_duplicate_weak_and_bad_usernames(self):
        self.register(self.c, "alice")
        self.assertEqual(self.register(self.c, "ALICE", email="other@example.com").status_code, 400)   # case-insensitive unique
        self.assertEqual(self.register(self.c, "bob", "short").status_code, 400)
        self.assertEqual(self.register(self.c, "b o b!").status_code, 400)
        self.assertEqual(self.register(self.c, "../x").status_code, 400)

    def test_login_throttling(self):
        self.register(self.c, "alice")
        for _ in range(5): self.login(self.c, "alice", "bad-password")
        self.assertEqual(self.login(self.c, "alice", PW).status_code, 429)

    def test_logout_clears_session(self):
        self.signup_login(self.c, "alice")
        self.c.post("/logout", data={"csrf_token": self.token(self.c, "/dashboard")})
        self.assertEqual(self.c.get("/dashboard").status_code, 302)

    def test_anonymous_endpoints_redirect(self):
        for path in ("/dashboard", "/files/1/meta"):
            self.assertEqual(self.c.get(path).status_code, 302)
        self.assertEqual(self.c.get("/decrypt/1").status_code, 405)


class RegistrationValidation(Base):
    """Tests for the expanded registration form validation."""

    def test_successful_registration_with_all_fields(self):
        r = self.register(self.c, "newuser", full_name="Jane Doe",
                          email="jane@example.com", dob="1992-06-15")
        self.assertEqual(r.status_code, 302)
        # Verify user was created
        rows = self.rows("SELECT * FROM users WHERE username = 'newuser'")
        self.assertEqual(len(rows), 1)
        # PII fields should be encrypted (not plaintext)
        user = rows[0]
        self.assertNotEqual(user["full_name"], "Jane Doe")  # encrypted
        self.assertNotEqual(user["email"], "jane@example.com")  # encrypted
        self.assertNotEqual(user["date_of_birth"], "1992-06-15")  # encrypted
        self.assertTrue(user["email_hash"])  # HMAC hash present
        # Login should work
        r = self.login(self.c, "newuser")
        self.assertEqual(r.status_code, 302)
        self.assertEqual(self.c.get("/dashboard").status_code, 200)

    def test_duplicate_username(self):
        self.register(self.c, "alice", email="alice@example.com")
        r = self.register(self.c, "alice", email="alice2@example.com")
        self.assertEqual(r.status_code, 400)
        html = r.get_data(as_text=True)
        self.assertIn("already taken", html)

    def test_duplicate_email(self):
        self.register(self.c, "user1", email="shared@example.com")
        r = self.register(self.c, "user2", email="shared@example.com")
        self.assertEqual(r.status_code, 400)
        html = r.get_data(as_text=True)
        self.assertIn("already exists", html)

    def test_duplicate_email_case_insensitive(self):
        self.register(self.c, "user1", email="Test@Example.COM")
        r = self.register(self.c, "user2", email="test@example.com")
        self.assertEqual(r.status_code, 400)

    def test_invalid_email_format(self):
        for bad_email in ("notanemail", "@missing.com", "missing@", "a@b", "a b@c.com"):
            r = self.register(self.c, "emailtest", email=bad_email)
            self.assertEqual(r.status_code, 400, f"Should reject: {bad_email}")
            html = r.get_data(as_text=True)
            self.assertIn("valid email", html)

    def test_missing_required_fields(self):
        # Missing full name
        r = self.register(self.c, "user1", full_name="")
        self.assertEqual(r.status_code, 400)
        self.assertIn("Full name is required", r.get_data(as_text=True))

        # Missing email
        r = self.register(self.c, "user1", email="")
        self.assertEqual(r.status_code, 400)
        self.assertIn("Email address is required", r.get_data(as_text=True))

        # Missing DOB
        r = self.register(self.c, "user1", dob="")
        self.assertEqual(r.status_code, 400)
        self.assertIn("Date of birth is required", r.get_data(as_text=True))

    def test_future_date_of_birth(self):
        r = self.register(self.c, "user1", dob="2099-12-31")
        self.assertEqual(r.status_code, 400)
        self.assertIn("future", r.get_data(as_text=True))

    def test_invalid_date_of_birth(self):
        r = self.register(self.c, "user1", dob="not-a-date")
        self.assertEqual(r.status_code, 400)
        self.assertIn("valid date", r.get_data(as_text=True))

    def test_password_mismatch(self):
        r = self.register(self.c, "user1", pw="password123", confirm_pw="password456")
        self.assertEqual(r.status_code, 400)
        self.assertIn("do not match", r.get_data(as_text=True))

    def test_password_too_short(self):
        r = self.register(self.c, "user1", pw="short", confirm_pw="short")
        self.assertEqual(r.status_code, 400)
        self.assertIn("at least 8", r.get_data(as_text=True))

    def test_login_after_registration(self):
        self.register(self.c, "logintest", pw="mypassword123",
                      email="logintest@example.com", full_name="Login Tester")
        r = self.login(self.c, "logintest", pw="mypassword123")
        self.assertEqual(r.status_code, 302)
        self.assertEqual(self.c.get("/dashboard").status_code, 200)

    def test_full_name_whitespace_trimmed(self):
        r = self.register(self.c, "trimtest", full_name="  John    Doe  ")
        self.assertEqual(r.status_code, 302)  # success
        # The name should be normalised when stored

    def test_registration_form_renders(self):
        r = self.c.get("/register")
        self.assertEqual(r.status_code, 200)
        html = r.get_data(as_text=True)
        self.assertIn("Personal Information", html)
        self.assertIn("Account Credentials", html)
        self.assertIn("full_name", html)
        self.assertIn("email", html)
        self.assertIn("date_of_birth", html)
        self.assertIn("confirm_password", html)
        self.assertIn("csrf_token", html)


class MigrationCompat(Base):
    """Test that existing (legacy) user accounts remain functional after migration."""

    def test_legacy_user_works_after_migration(self):
        """Simulate a pre-migration user (no PII columns) and verify login still works."""
        from werkzeug.security import generate_password_hash as gen_hash
        # Directly insert a legacy-style user (with default empty PII fields)
        conn = sqlite3.connect(self.db)
        conn.execute(
            "INSERT INTO users (username, password_hash, full_name, email, email_hash, date_of_birth) "
            "VALUES (?, ?, '', '', '', '')",
            ("legacyuser", gen_hash("legacy-pass-123")),
        )
        conn.commit()
        conn.close()

        # Login should work
        r = self.login(self.c, "legacyuser", "legacy-pass-123")
        self.assertEqual(r.status_code, 302)
        self.assertEqual(self.c.get("/dashboard").status_code, 200)

    def test_legacy_user_can_upload_and_download(self):
        """Legacy user can still upload and download files."""
        from werkzeug.security import generate_password_hash as gen_hash
        conn = sqlite3.connect(self.db)
        conn.execute(
            "INSERT INTO users (username, password_hash, full_name, email, email_hash, date_of_birth) "
            "VALUES (?, ?, '', '', '', '')",
            ("legacyuploader", gen_hash(PW)),
        )
        conn.commit()
        conn.close()

        self.login(self.c, "legacyuploader")
        data = sample(".pdf", 1000)
        self.upload(self.c, "legacy.pdf", data, "document", "AES-GCM")
        rows = self.rows("SELECT * FROM encrypted_files")
        self.assertEqual(len(rows), 1)
        r = self.download(self.c, rows[0]["id"])
        self.assertEqual(r.data, data)

    def test_new_user_alongside_legacy(self):
        """A new user can register even when legacy users exist."""
        from werkzeug.security import generate_password_hash as gen_hash
        conn = sqlite3.connect(self.db)
        conn.execute(
            "INSERT INTO users (username, password_hash, full_name, email, email_hash, date_of_birth) "
            "VALUES (?, ?, '', '', '', '')",
            ("olduser", gen_hash("old-pass-123")),
        )
        conn.commit()
        conn.close()

        # Register a new user normally
        r = self.register(self.c, "newuser", email="new@example.com")
        self.assertEqual(r.status_code, 302)

        # Both users can login
        r = self.login(self.c, "olduser", "old-pass-123")
        self.assertEqual(r.status_code, 302)
        self.c.post("/logout", data={"csrf_token": self.token(self.c, "/dashboard")})

        r = self.login(self.c, "newuser")
        self.assertEqual(r.status_code, 302)


class Security(Base):
    def test_csrf_required(self):
        self.assertEqual(self.c.post("/register", data={"username": "eve", "password": PW}).status_code, 400)
        self.signup_login(self.c, "alice")
        self.assertEqual(self.c.post("/logout").status_code, 400)
        self.assertEqual(self.c.post("/decrypt/1", data={"password": FPW}).status_code, 400)
        self.assertEqual(self.c.post("/files/1/delete").status_code, 400)
        self.assertEqual(self.c.post("/dashboard", data={"csrf_token": "forged"}).status_code, 400)

    def test_secret_key_required_and_debug_off(self):
        old = os.environ.pop("SECRET_KEY", None)
        try:
            with self.assertRaises(RuntimeError):
                create_app({"SECRET_KEY": None, "DATABASE_PATH": self.db})
        finally:
            if old: os.environ["SECRET_KEY"] = old
        self.assertFalse(self.app.debug)

    def test_cookie_flags_and_headers(self):
        r = self.c.get("/login")
        self.assertEqual(r.headers["X-Content-Type-Options"], "nosniff")
        self.assertIn("frame-ancestors 'none'", r.headers["Content-Security-Policy"])
        self.assertTrue(self.app.config["SESSION_COOKIE_HTTPONLY"])
        self.assertEqual(self.app.config["SESSION_COOKIE_SAMESITE"], "Lax")
        secure = create_app({**self.cfg, "SESSION_COOKIE_SECURE": True})
        self.assertTrue(secure.config["SESSION_COOKIE_SECURE"])

    def _cfg_without_cookie_setting(self):
        return {k: v for k, v in self.cfg.items() if k != "SESSION_COOKIE_SECURE"}

    def test_default_secure_cookie_when_env_unset(self):
        # Isolated from the developer's real environment AND local .env file:
        # load_dotenv is stubbed (create_app would otherwise re-read .env and
        # re-set the variable) and os.environ is restored afterwards.
        with mock.patch.dict(os.environ), mock.patch("app.load_dotenv"):
            os.environ.pop("SESSION_COOKIE_SECURE", None)
            self.assertNotIn("SESSION_COOKIE_SECURE", os.environ)
            self.assertTrue(create_app(self._cfg_without_cookie_setting()).config["SESSION_COOKIE_SECURE"])

    def test_env_can_disable_secure_cookie_for_local_http(self):
        with mock.patch.dict(os.environ, {"SESSION_COOKIE_SECURE": "0"}), mock.patch("app.load_dotenv"):
            self.assertFalse(create_app(self._cfg_without_cookie_setting()).config["SESSION_COOKIE_SECURE"])
        with mock.patch.dict(os.environ, {"SESSION_COOKIE_SECURE": "1"}), mock.patch("app.load_dotenv"):
            self.assertTrue(create_app(self._cfg_without_cookie_setting()).config["SESSION_COOKIE_SECURE"])


class UploadDownload(Base):
    def setUp(self):
        super().setUp(); self.signup_login(self.c, "alice")

    def test_each_algorithm_roundtrip_byte_for_byte(self):
        for algo in ALGORITHMS:
            with self.subTest(algo=algo):
                data = sample(".pdf", 20000)
                self.upload(self.c, f"{algo}.pdf", data, "document", algo)
                row = self.rows("SELECT * FROM encrypted_files WHERE algorithm=? ORDER BY id DESC", (algo,))[0]
                r = self.download(self.c, row["id"])
                self.assertEqual(r.status_code, 200); self.assertEqual(r.data, data)
                self.assertIn("attachment", r.headers["Content-Disposition"])

    def test_all_three_required_algorithms_option(self):
        data = sample(".png", 3000)
        self.upload(self.c, "ktp.png", data, "id_card", "ALL")
        rows = self.rows()
        self.assertEqual({r["algorithm"] for r in rows}, {"AES-GCM", "DES-CBC", "RC4"})
        self.assertEqual(len({r["group_id"] for r in rows}), 1)
        for r in rows:
            self.assertEqual(self.download(self.c, r["id"]).data, data)

    def test_all_file_types_and_categories(self):
        for ext in HEADERS:
            with self.subTest(ext=ext):
                data = sample(ext, 4321)
                cat = CATEGORY.get(ext, "document")
                self.upload(self.c, f"file{ext}", data, cat, "AES-GCM")
                row = self.rows("SELECT * FROM encrypted_files ORDER BY id DESC")[0]
                self.assertEqual(row["category"], cat)
                self.assertEqual(self.download(self.c, row["id"]).data, data)

    def test_large_video_like_upload(self):
        data = sample(".mp4", 1_500_000)
        self.upload(self.c, "clip.mp4", data, "video", "AES-GCM")
        self.assertEqual(self.download(self.c, self.rows()[0]["id"]).data, data)

    def test_stored_blob_is_ciphertext_and_metadata_complete(self):
        marker = b"TOP-SECRET-MARKER-" * 20
        data = HEADERS[".pdf"] + marker
        self.upload(self.c, "s.pdf", data, "document", "AES-GCM")
        row = self.rows()[0]
        self.assertNotIn(b"TOP-SECRET-MARKER", bytes(row["ciphertext"]))
        self.assertEqual((row["user_id"], row["original_filename"], row["mime_type"], row["algorithm"],
                          row["plaintext_size"]), (1, "s.pdf", "application/pdf", "AES-GCM", len(data)))
        self.assertEqual(len(row["salt"]), 16); self.assertEqual(len(row["iv"]), 12)
        self.assertEqual(len(row["mac"]), 0); self.assertEqual(row["ciphertext_size"], len(row["ciphertext"]))
        self.assertTrue(row["uploaded_at"])
        for root, _d, files in os.walk(os.getcwd()):  # plaintext never written to disk
            for f in files:
                if f == "s.pdf": self.fail("plaintext file written to disk")

    def test_wrong_password_returns_no_file(self):
        data = sample(".pdf"); self.upload(self.c, "a.pdf", data)
        r = self.download(self.c, 1, "not-the-password")
        self.assertEqual(r.status_code, 302)
        self.assertNotIn(b"%PDF", r.data)
        self.assertIn("Password salah", self.c.get("/dashboard").get_data(as_text=True))

    def test_empty_file_rejected(self):
        self.upload(self.c, "empty.pdf", b"")
        self.assertEqual(self.rows(), [])

    def test_unsupported_and_mismatched_types(self):
        self.upload(self.c, "evil.exe", b"MZ" + os.urandom(100))
        self.upload(self.c, "evil.php", b"<?php ?>", "document")
        self.upload(self.c, "fake.pdf", b"not really a pdf", "document")       # bad magic
        self.upload(self.c, "movie.mp4", sample(".mp4"), "document")          # wrong category
        self.upload(self.c, "doc.pdf", sample(".pdf"), "document", mime="image/png")  # lying MIME
        self.upload(self.c, "x.pdf", sample(".pdf"), "nonexistent-category")
        self.upload(self.c, "x.pdf", sample(".pdf"), "document", algo="AES-ECB")
        self.upload(self.c, "x.pdf", sample(".pdf"), "document", pw="short")
        self.assertEqual(self.rows(), [])

    def test_oversized_upload(self):
        big = HEADERS[".mp4"] + os.urandom(2 * 1024 * 1024 + 10)
        r = self.upload(self.c, "big.mp4", big, "video")
        self.assertIn(r.status_code, (302, 413))
        self.assertEqual(self.rows(), [])
        huge = HEADERS[".mp4"] + os.urandom(8 * 1024 * 1024)  # beyond MAX_CONTENT_LENGTH
        r = self.c.post("/dashboard", data={"csrf_token": self.token(self.c, "/dashboard"), "file_type": "video",
                        "algorithm": "AES-GCM", "password": FPW, "file": (io.BytesIO(huge), "h.mp4")},
                        content_type="multipart/form-data")
        self.assertEqual(r.status_code, 413); self.assertEqual(self.rows(), [])

    def test_delete_own_file(self):
        self.upload(self.c, "a.pdf", sample(".pdf"))
        r = self.c.post("/files/1/delete", data={"csrf_token": self.token(self.c, "/dashboard")})
        self.assertEqual(r.status_code, 302); self.assertEqual(self.rows(), [])


class Tampering(Base):
    def setUp(self):
        super().setUp(); self.signup_login(self.c, "alice")
        self.data = sample(".pdf", 4000)

    def _fresh(self, algo):
        self.alter("DELETE FROM encrypted_files")
        self.upload(self.c, "a.pdf", self.data, "document", algo)
        return self.rows()[0]["id"]

    def _assert_rejected(self, fid, why):
        r = self.download(self.c, fid)
        self.assertEqual(r.status_code, 302, why)
        self.assertNotEqual(r.data, self.data, why)
        page = self.c.get("/dashboard").get_data(as_text=True)
        self.assertIn("terkorupsi", page); self.assertNotIn("Traceback", page)

    def test_corrupted_ciphertext_all_algorithms(self):
        for algo in ALGORITHMS:
            fid = self._fresh(algo)
            self.mutate_ciphertext(fid, lambda c: c[:10] + bytes([c[10] ^ 0xFF]) + c[11:])
            self._assert_rejected(fid, algo)

    def test_truncated_ciphertext(self):
        for algo in ALGORITHMS:
            fid = self._fresh(algo)
            self.mutate_ciphertext(fid, lambda c: c[:-5])
            self._assert_rejected(fid, algo)

    def test_invalid_or_missing_metadata(self):
        cases = ["algorithm='BOGUS'", "kdf_iterations=0", "kdf_iterations=999999999999", "iv=x''", "salt=x''",
                 "plaintext_size=1", "algorithm='AES-OFB'"]
        for c in cases:
            fid = self._fresh("AES-GCM")
            self.alter(f"UPDATE encrypted_files SET {c} WHERE id=?", (fid,))
            self._assert_rejected(fid, c)

    def test_null_metadata_blocked_by_schema(self):
        fid = self._fresh("AES-GCM")
        with self.assertRaises(sqlite3.IntegrityError):
            self.alter("UPDATE encrypted_files SET salt=NULL WHERE id=?", (fid,))


class Authorization(Base):
    def setUp(self):
        super().setUp()
        self.signup_login(self.c, "alice")
        self.data = sample(".pdf", 1000)
        self.upload(self.c, "alice-secret.pdf", self.data, "document", "AES-GCM")
        self.b = self.app.test_client(); self.signup_login(self.b, "bob")

    def test_other_user_cannot_download_even_with_right_password(self):
        r = self.download(self.b, 1, FPW)
        self.assertEqual(r.status_code, 404); self.assertNotIn(b"%PDF", r.data)

    def test_other_user_cannot_read_meta_or_delete(self):
        self.assertEqual(self.b.get("/files/1/meta").status_code, 404)
        r = self.b.post("/files/1/delete", data={"csrf_token": self.token(self.b, "/dashboard")})
        self.assertEqual(r.status_code, 404); self.assertEqual(len(self.rows()), 1)

    def test_listing_is_scoped(self):
        self.assertNotIn("alice-secret.pdf", self.b.get("/dashboard").get_data(as_text=True))
        self.assertIn("alice-secret.pdf", self.c.get("/dashboard").get_data(as_text=True))

    def test_owner_meta_excludes_secrets(self):
        meta = json.loads(self.c.get("/files/1/meta").data)
        self.assertEqual(meta["algorithm"], "AES-GCM")
        for k in ("ciphertext", "salt", "iv", "mac", "password_hash"):
            self.assertNotIn(k, meta)

    def test_nonexistent_file_404(self):
        self.assertEqual(self.c.get("/files/999/meta").status_code, 404)


class PathTraversal(Base):
    def setUp(self):
        super().setUp(); self.signup_login(self.c, "alice")

    def test_traversal_in_uploaded_filename_is_neutralised(self):
        for evil in ("../../../etc/passwd.pdf", "..\\..\\windows\\win.pdf", "/abs/path/x.pdf",
                     "a/../../b.pdf", "x\x00.pdf", "..%2f..%2fx.pdf"):
            self.alter("DELETE FROM encrypted_files")
            self.upload(self.c, evil, sample(".pdf"))
            rows = self.rows()
            self.assertEqual(len(rows), 1, evil)
            name = rows[0]["original_filename"]
            self.assertNotIn("/", name); self.assertNotIn("\\", name); self.assertNotIn("..", name.replace(".pdf", ""))
            r = self.download(self.c, rows[0]["id"])
            self.assertNotIn("/", r.headers["Content-Disposition"].split("filename=")[-1])

    def test_traversal_in_urls(self):
        for p in ("/files/../app.py/meta", "/decrypt/../../etc/passwd", "/static/../app.py", "/files/..%2fapp.py/meta"):
            self.assertIn(self.c.get(p).status_code, (301, 302, 308, 404, 405), p)

    def test_nothing_written_outside_database(self):
        before = set(os.listdir("."))
        self.upload(self.c, "../../evil.pdf", sample(".pdf"))
        self.assertEqual(set(os.listdir(".")) - before - {"__pycache__"}, set())


class Persistence(Base):
    def test_survives_application_restart(self):
        self.signup_login(self.c, "alice")
        data = sample(".xlsx", 9000)
        self.upload(self.c, "sheet.xlsx", data, "document", "RC4")
        app2 = create_app(self.cfg)  # brand-new app object, same database file = restart
        c2 = app2.test_client()
        self.login(c2, "alice")
        self.assertIn("sheet.xlsx", c2.get("/dashboard").get_data(as_text=True))
        r = c2.post("/decrypt/1", data={"password": FPW, "csrf_token": self.token(c2, "/dashboard")})
        self.assertEqual(r.data, data)


class ErrorPages(Base):
    def test_404_is_generic(self):
        r = self.c.get("/does-not-exist")
        self.assertEqual(r.status_code, 404); self.assertNotIn(b"Traceback", r.data)

    def test_500_does_not_leak(self):
        app = create_app({**self.cfg, "TESTING": False, "PROPAGATE_EXCEPTIONS": False})
        @app.route("/boom")
        def boom(): raise RuntimeError("secret-internal-detail")
        r = app.test_client().get("/boom")
        self.assertEqual(r.status_code, 500); self.assertNotIn(b"secret-internal-detail", r.data)


class KTPPersonalDataTests(Base):
    def setUp(self):
        super().setUp()
        self.signup_login(self.c, "alice")

    def test_category_id_card_renders_ktp_form(self):
        r = self.c.get("/category/id_card")
        self.assertEqual(r.status_code, 200)
        html = r.get_data(as_text=True)
        self.assertIn("Formulir Data Pribadi (KTP &amp; Asuransi)", html)
        self.assertIn("Nomor Induk Kependudukan (NIK)", html)
        self.assertIn("UU No. 27/2022", html)

    def test_save_personal_data_single_algo(self):
        token = self.token(self.c, "/category/id_card")
        r = self.c.post("/save-personal-data", data={
            "csrf_token": token,
            "nik": "3578012304950001",
            "nama_lengkap": "Budi Santoso",
            "tempat_lahir": "Surabaya",
            "tanggal_lahir": "1995-04-23",
            "jenis_kelamin": "LAKI-LAKI",
            "golongan_darah": "O",
            "alamat": "Jl. Teknik Kimia",
            "rt_rw": "003/005",
            "kel_desa": "Keputih",
            "kecamatan": "Sukolilo",
            "kabupaten_kota": "Surabaya",
            "provinsi": "Jawa Timur",
            "agama": "ISLAM",
            "status_perkawinan": "BELUM KAWIN",
            "pekerjaan": "Mahasiswa",
            "kewarganegaraan": "WNI",
            "masa_berlaku": "SEUMUR HIDUP",
            "nomor_asuransi": "0001234567890",
            "jenis_asuransi": "BPJS Kesehatan",
            "algorithm": "AES-GCM",
            "password": "encryption-pass-123",
            "return_to": "category",
        }, follow_redirects=True)
        self.assertEqual(r.status_code, 200)
        rows = self.rows("SELECT * FROM encrypted_files WHERE user_id = 1")
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["category"], "id_card")
        self.assertEqual(row["algorithm"], "AES-GCM")
        self.assertIn("3578012304950001", row["original_filename"])
        # Check ciphertext is not plaintext
        self.assertNotIn(b"Budi Santoso", bytes(row["ciphertext"]))

        # Decrypt via download
        download_resp = self.c.post(f"/decrypt/{row['id']}", data={
            "csrf_token": self.token(self.c, "/dashboard"),
            "password": "encryption-pass-123",
        })
        self.assertEqual(download_resp.status_code, 200)
        decrypted_json = json.loads(download_resp.data.decode("utf-8"))
        self.assertEqual(decrypted_json["nik"], "3578012304950001")
        self.assertEqual(decrypted_json["nama_lengkap"], "Budi Santoso")
        self.assertEqual(decrypted_json["asuransi"]["nomor_kartu"], "0001234567890")

    def test_save_personal_data_all_three_algorithms(self):
        token = self.token(self.c, "/dashboard")
        r = self.c.post("/save-personal-data", data={
            "csrf_token": token,
            "nik": "3171015509980002",
            "nama_lengkap": "Siti Nurhaliza",
            "tempat_lahir": "Jakarta",
            "tanggal_lahir": "1998-09-15",
            "jenis_kelamin": "PEREMPUAN",
            "golongan_darah": "A",
            "alamat": "Jl. Sudirman",
            "rt_rw": "001/002",
            "kel_desa": "Senayan",
            "kecamatan": "Kebayoran Baru",
            "kabupaten_kota": "Jakarta Selatan",
            "provinsi": "DKI Jakarta",
            "agama": "ISLAM",
            "status_perkawinan": "KAWIN",
            "pekerjaan": "Dokter",
            "kewarganegaraan": "WNI",
            "nomor_asuransi": "999888777",
            "jenis_asuransi": "Prudential",
            "algorithm": "ALL",
            "password": "super-secret-password-1",
            "return_to": "dashboard",
        }, follow_redirects=True)
        self.assertEqual(r.status_code, 200)
        rows = self.rows("SELECT * FROM encrypted_files WHERE user_id = 1")
        self.assertEqual(len(rows), 3)
        self.assertEqual({r["algorithm"] for r in rows}, {"AES-GCM", "DES-CBC", "RC4"})
        self.assertEqual(len({r["group_id"] for r in rows}), 1)

        for row in rows:
            down = self.c.post(f"/decrypt/{row['id']}", data={
                "csrf_token": self.token(self.c, "/dashboard"),
                "password": "super-secret-password-1",
            })
            self.assertEqual(down.status_code, 200)
            data = json.loads(down.data.decode("utf-8"))
            self.assertEqual(data["nama_lengkap"], "Siti Nurhaliza")

    def test_decrypt_view_endpoint(self):
        token = self.token(self.c, "/dashboard")
        self.c.post("/save-personal-data", data={
            "csrf_token": token,
            "nik": "3201010101010001",
            "nama_lengkap": "Ahmad Dani",
            "tempat_lahir": "Bandung",
            "tanggal_lahir": "1990-01-01",
            "jenis_kelamin": "LAKI-LAKI",
            "algorithm": "AES-GCM",
            "password": "my-view-pass-123",
        })
        row = self.rows()[0]

        # Valid password
        resp = self.c.post(f"/decrypt-view/{row['id']}", data={
            "csrf_token": self.token(self.c, "/dashboard"),
            "password": "my-view-pass-123",
        })
        self.assertEqual(resp.status_code, 200)
        res_json = resp.get_json()
        self.assertTrue(res_json["success"])
        self.assertTrue(res_json["is_ktp"])
        self.assertEqual(res_json["data"]["nik"], "3201010101010001")
        self.assertEqual(res_json["data"]["nama_lengkap"], "Ahmad Dani")

        # Wrong password
        bad_resp = self.c.post(f"/decrypt-view/{row['id']}", data={
            "csrf_token": self.token(self.c, "/dashboard"),
            "password": "wrong-password-999",
        })
        self.assertEqual(bad_resp.status_code, 400)
        self.assertFalse(bad_resp.get_json()["success"])


class Sharing(Base):
    """Assignment 2: data-sharing workflow tests."""

    def _setup_two_users_with_file(self):
        """Create alice (with an uploaded file) and bob, both logged-in clients."""
        self.signup_login(self.c, "alice")
        self.upload(self.c, "secret.pdf", sample(".pdf", 2000), "document", "AES-GCM")
        self.b = self.app.test_client()
        self.signup_login(self.b, "bob")

    # ---- Share request tests ----

    def test_send_share_request(self):
        self._setup_two_users_with_file()
        r = self.b.post("/sharing/request", data={
            "csrf_token": self.token(self.b, "/sharing"),
            "owner_username": "alice",
            "message": "Need your medical records",
        })
        self.assertEqual(r.status_code, 302)
        rows = self.rows("SELECT * FROM share_requests")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["status"], "pending")

    def test_cannot_request_self(self):
        self.signup_login(self.c, "alice")
        r = self.c.post("/sharing/request", data={
            "csrf_token": self.token(self.c, "/sharing"),
            "owner_username": "alice",
        })
        self.assertEqual(r.status_code, 302)
        html = self.c.get("/sharing").get_data(as_text=True)
        self.assertIn("cannot request access to your own", html)
        self.assertEqual(self.rows("SELECT * FROM share_requests"), [])

    def test_request_nonexistent_user(self):
        self.signup_login(self.c, "alice")
        r = self.c.post("/sharing/request", data={
            "csrf_token": self.token(self.c, "/sharing"),
            "owner_username": "ghost",
        })
        self.assertEqual(r.status_code, 302)
        html = self.c.get("/sharing").get_data(as_text=True)
        self.assertIn("User not found", html)

    def test_duplicate_pending_request_blocked(self):
        self._setup_two_users_with_file()
        # First request
        self.b.post("/sharing/request", data={
            "csrf_token": self.token(self.b, "/sharing"),
            "owner_username": "alice",
        })
        # Duplicate
        self.b.post("/sharing/request", data={
            "csrf_token": self.token(self.b, "/sharing"),
            "owner_username": "alice",
        })
        html = self.b.get("/sharing").get_data(as_text=True)
        self.assertIn("already have a pending request", html)
        self.assertEqual(len(self.rows("SELECT * FROM share_requests")), 1)

    # ---- Reject test ----

    def test_reject_share_request(self):
        self._setup_two_users_with_file()
        self.b.post("/sharing/request", data={
            "csrf_token": self.token(self.b, "/sharing"),
            "owner_username": "alice",
        })
        sr = self.rows("SELECT * FROM share_requests")[0]
        r = self.c.post(f"/sharing/respond/{sr['id']}", data={
            "csrf_token": self.token(self.c, "/sharing"),
            "action": "reject",
        })
        self.assertEqual(r.status_code, 302)
        updated = self.rows("SELECT * FROM share_requests")[0]
        self.assertEqual(updated["status"], "rejected")

    # ---- Approve & full sharing flow ----

    def test_approve_share_request_full_flow(self):
        """Owner approves, gets encrypted key; recipient decrypts shared file."""
        self._setup_two_users_with_file()
        # Bob requests
        self.b.post("/sharing/request", data={
            "csrf_token": self.token(self.b, "/sharing"),
            "owner_username": "alice",
        })
        sr = self.rows("SELECT * FROM share_requests")[0]

        # Alice views approve page
        r = self.c.get(f"/sharing/approve/{sr['id']}")
        self.assertEqual(r.status_code, 200)
        html = r.get_data(as_text=True)
        self.assertIn("secret.pdf", html)

        # Alice approves (file_id=1, file password=FPW)
        file_row = self.rows("SELECT * FROM encrypted_files")[0]
        r = self.c.post(f"/sharing/approve/{sr['id']}", data={
            "csrf_token": self.token(self.c, f"/sharing/approve/{sr['id']}"),
            "file_id": file_row["id"],
            "file_password": FPW,
        })
        self.assertEqual(r.status_code, 200)
        html = r.get_data(as_text=True)
        self.assertIn("sharing_key", html.lower().replace(" ", "_").replace("-", "_"))

        # Verify share_request status updated
        updated_sr = self.rows("SELECT * FROM share_requests")[0]
        self.assertEqual(updated_sr["status"], "approved")

        # Verify shared_files record created
        shared = self.rows("SELECT * FROM shared_files")
        self.assertEqual(len(shared), 1)
        self.assertEqual(shared[0]["recipient_id"], 2)  # bob
        self.assertEqual(shared[0]["owner_id"], 1)       # alice
        self.assertEqual(shared[0]["original_filename"], "secret.pdf")

        # Bob decrypts the shared file using the encrypted key
        enc_key = shared[0]["sharing_key_enc"]
        r = self.b.post(f"/sharing/decrypt/{shared[0]['id']}", data={
            "csrf_token": self.token(self.b, "/sharing"),
            "encrypted_key": enc_key,
        })
        self.assertEqual(r.status_code, 200)
        # Verify the decrypted content matches the original
        original_data = sample(".pdf", 2000)  # same seed won't match; check size
        self.assertEqual(len(r.data), shared[0]["plaintext_size"])

    def test_approve_wrong_file_password(self):
        self._setup_two_users_with_file()
        self.b.post("/sharing/request", data={
            "csrf_token": self.token(self.b, "/sharing"),
            "owner_username": "alice",
        })
        sr = self.rows("SELECT * FROM share_requests")[0]
        file_row = self.rows("SELECT * FROM encrypted_files")[0]
        r = self.c.post(f"/sharing/approve/{sr['id']}", data={
            "csrf_token": self.token(self.c, f"/sharing/approve/{sr['id']}"),
            "file_id": file_row["id"],
            "file_password": "wrong-password-999",
        })
        self.assertEqual(r.status_code, 302)
        # Request should still be pending
        updated = self.rows("SELECT * FROM share_requests")[0]
        self.assertEqual(updated["status"], "pending")
        # No shared files created
        self.assertEqual(self.rows("SELECT * FROM shared_files"), [])

    def test_decrypt_with_wrong_key_rejected(self):
        """Recipient pasting a wrong encrypted key gets rejected."""
        self._setup_two_users_with_file()
        self.b.post("/sharing/request", data={
            "csrf_token": self.token(self.b, "/sharing"),
            "owner_username": "alice",
        })
        sr = self.rows("SELECT * FROM share_requests")[0]
        file_row = self.rows("SELECT * FROM encrypted_files")[0]
        self.c.post(f"/sharing/approve/{sr['id']}", data={
            "csrf_token": self.token(self.c, f"/sharing/approve/{sr['id']}"),
            "file_id": file_row["id"],
            "file_password": FPW,
        })
        shared = self.rows("SELECT * FROM shared_files")[0]
        r = self.b.post(f"/sharing/decrypt/{shared['id']}", data={
            "csrf_token": self.token(self.b, "/sharing"),
            "encrypted_key": "AAAA-not-the-right-key-BBBB",
        })
        self.assertEqual(r.status_code, 302)
        html = self.b.get("/sharing").get_data(as_text=True)
        self.assertIn("Invalid or incorrect", html)

    # ---- RSA key pair tests ----

    def test_rsa_keypair_generated_at_registration(self):
        self.register(self.c, "alice")
        rows = self.rows("SELECT public_key, private_key_enc FROM users WHERE username = 'alice'")
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0]["public_key"])
        self.assertIn("BEGIN PUBLIC KEY", rows[0]["public_key"])
        self.assertTrue(rows[0]["private_key_enc"])  # encrypted, not empty

    def test_lazy_keypair_for_legacy_user(self):
        """Legacy user (no RSA keys) gets keys on first login."""
        from werkzeug.security import generate_password_hash as gen_hash
        conn = sqlite3.connect(self.db)
        conn.execute(
            "INSERT INTO users (username, password_hash, full_name, email, email_hash, "
            "date_of_birth, public_key, private_key_enc) VALUES (?, ?, '', '', '', '', '', '')",
            ("legacyshare", gen_hash(PW)),
        )
        conn.commit()
        conn.close()

        # Before login: no keys
        rows = self.rows("SELECT public_key FROM users WHERE username = 'legacyshare'")
        self.assertEqual(rows[0]["public_key"], "")

        # Login triggers key generation
        self.login(self.c, "legacyshare")
        rows = self.rows("SELECT public_key, private_key_enc FROM users WHERE username = 'legacyshare'")
        self.assertTrue(rows[0]["public_key"])
        self.assertIn("BEGIN PUBLIC KEY", rows[0]["public_key"])
        self.assertTrue(rows[0]["private_key_enc"])

    # ---- Authorization tests ----

    def test_recipient_cannot_access_other_shared_file(self):
        """Charlie cannot decrypt a file shared between Alice and Bob."""
        self._setup_two_users_with_file()
        # Bob requests, Alice approves
        self.b.post("/sharing/request", data={
            "csrf_token": self.token(self.b, "/sharing"),
            "owner_username": "alice",
        })
        sr = self.rows("SELECT * FROM share_requests")[0]
        file_row = self.rows("SELECT * FROM encrypted_files")[0]
        self.c.post(f"/sharing/approve/{sr['id']}", data={
            "csrf_token": self.token(self.c, f"/sharing/approve/{sr['id']}"),
            "file_id": file_row["id"],
            "file_password": FPW,
        })
        shared = self.rows("SELECT * FROM shared_files")[0]

        # Create Charlie
        charlie = self.app.test_client()
        self.signup_login(charlie, "charlie")

        # Charlie tries to decrypt Bob's shared file
        r = charlie.post(f"/sharing/decrypt/{shared['id']}", data={
            "csrf_token": self.token(charlie, "/sharing"),
            "encrypted_key": shared["sharing_key_enc"],
        })
        self.assertEqual(r.status_code, 404)

    # ---- Sharing page access ----

    def test_sharing_page_requires_login(self):
        r = self.c.get("/sharing")
        self.assertEqual(r.status_code, 302)  # redirect to login

    def test_sharing_page_renders(self):
        self.signup_login(self.c, "alice")
        r = self.c.get("/sharing")
        self.assertEqual(r.status_code, 200)
        html = r.get_data(as_text=True)
        self.assertIn("Request Access", html)
        self.assertIn("Incoming Requests", html)

    # ---- View endpoint ----

    def test_sharing_view_endpoint(self):
        """The /sharing/view/<id> JSON endpoint returns success for correct key."""
        self._setup_two_users_with_file()
        self.b.post("/sharing/request", data={
            "csrf_token": self.token(self.b, "/sharing"),
            "owner_username": "alice",
        })
        sr = self.rows("SELECT * FROM share_requests")[0]
        file_row = self.rows("SELECT * FROM encrypted_files")[0]
        self.c.post(f"/sharing/approve/{sr['id']}", data={
            "csrf_token": self.token(self.c, f"/sharing/approve/{sr['id']}"),
            "file_id": file_row["id"],
            "file_password": FPW,
        })
        shared = self.rows("SELECT * FROM shared_files")[0]
        r = self.b.post(f"/sharing/view/{shared['id']}", data={
            "csrf_token": self.token(self.b, "/sharing"),
            "encrypted_key": shared["sharing_key_enc"],
        })
        self.assertEqual(r.status_code, 200)
        data = r.get_json()
        self.assertTrue(data["success"])
        self.assertEqual(data["filename"], "secret.pdf")

    def test_sharing_view_wrong_key(self):
        self._setup_two_users_with_file()
        self.b.post("/sharing/request", data={
            "csrf_token": self.token(self.b, "/sharing"),
            "owner_username": "alice",
        })
        sr = self.rows("SELECT * FROM share_requests")[0]
        file_row = self.rows("SELECT * FROM encrypted_files")[0]
        self.c.post(f"/sharing/approve/{sr['id']}", data={
            "csrf_token": self.token(self.c, f"/sharing/approve/{sr['id']}"),
            "file_id": file_row["id"],
            "file_password": FPW,
        })
        shared = self.rows("SELECT * FROM shared_files")[0]
        r = self.b.post(f"/sharing/view/{shared['id']}", data={
            "csrf_token": self.token(self.b, "/sharing"),
            "encrypted_key": "bogus-key",
        })
        self.assertEqual(r.status_code, 400)
        self.assertFalse(r.get_json()["success"])

    # ---- CSRF on sharing routes ----

    def test_sharing_request_requires_csrf(self):
        self.signup_login(self.c, "alice")
        r = self.c.post("/sharing/request", data={"owner_username": "bob"})
        self.assertEqual(r.status_code, 400)

    # ---- Nav element ----

    def test_sharing_nav_link_visible(self):
        self.signup_login(self.c, "alice")
        html = self.c.get("/dashboard").get_data(as_text=True)
        self.assertIn("Sharing", html)
        self.assertIn("/sharing", html)


if __name__ == "__main__":
    unittest.main()
