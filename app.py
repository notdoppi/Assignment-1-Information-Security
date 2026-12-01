"""Secure Private Data Vault - Flask application (application factory)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import time
import uuid
from datetime import date, datetime
from pathlib import Path

from flask import (Flask, abort, flash, g, jsonify, redirect, render_template,
                   request, send_file, session, url_for)
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.security import check_password_hash, generate_password_hash

from database import db as dbm
from digital_signature.routes import register_signature_routes
from uploads import CATEGORIES, UploadError, _magic_ok, sanitize_filename, validate_upload
from vault_crypto import ALGORITHMS, DecryptionError, Envelope, decrypt_bytes, encrypt_bytes

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
EMAIL_RE = re.compile(r"^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*\.[a-zA-Z]{2,}$")
MIN_PASSWORD = 8
MAX_PASSWORD = 256
MAX_FULL_NAME = 128
# What the user may pick in the form. "ALL" stores three independent copies.
REQUIRED_TRIO = ("AES-GCM", "DES-CBC", "RC4")
ALGORITHM_CHOICES = list(ALGORITHMS) + ["ALL"]
_DUMMY_HASH = generate_password_hash("dummy-password-for-timing")


# --------------- PII encryption helpers (AES-GCM, application-level key) ------

def _pii_key() -> bytes:
    """Return the 32-byte PII encryption key from the environment.

    Falls back to SECRET_KEY when PII_ENCRYPTION_KEY is not set, so the
    app works out of the box while still encouraging a separate key.
    """
    raw = os.environ.get("PII_ENCRYPTION_KEY") or os.environ.get("SECRET_KEY", "")
    if not raw:
        raise RuntimeError("Neither PII_ENCRYPTION_KEY nor SECRET_KEY is set.")
    # Derive a fixed 32-byte key via SHA-256 so any length of env var works.
    return hashlib.sha256(raw.encode("utf-8")).digest()


def _encrypt_pii(plaintext: str) -> str:
    """Encrypt a PII string with AES-256-GCM.  Returns base64(nonce + ciphertext + tag)."""
    if not plaintext:
        return ""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    key = _pii_key()
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), None)
    return base64.b64encode(nonce + ct).decode("ascii")


def _decrypt_pii(token: str) -> str:
    """Decrypt a PII string previously encrypted by _encrypt_pii."""
    if not token:
        return ""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    key = _pii_key()
    raw = base64.b64decode(token)
    nonce, ct = raw[:12], raw[12:]
    return AESGCM(key).decrypt(nonce, ct, None).decode("utf-8")


def _email_hmac(email: str) -> str:
    """Produce a deterministic HMAC-SHA256 hex digest for a normalised email."""
    if not email:
        return ""
    key = _pii_key()
    return hmac.new(key, email.strip().lower().encode("utf-8"), hashlib.sha256).hexdigest()


def _normalise_email(email: str) -> str:
    """Lowercase and strip an email address."""
    return email.strip().lower()


# --------------- RSA key management (for data sharing) ------

def _generate_rsa_keypair() -> tuple[str, str]:
    """Generate RSA-2048 key pair.  Returns (public_pem, private_pem)."""
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives import serialization
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")
    priv_pem = private_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()
    ).decode("ascii")
    return pub_pem, priv_pem


def _store_keypair_for_user(conn, user_id: int) -> None:
    """Generate and store an RSA key pair for a user who doesn't have one."""
    pub_pem, priv_pem = _generate_rsa_keypair()
    priv_enc = _encrypt_pii(priv_pem)
    conn.execute(
        "UPDATE users SET public_key = ?, private_key_enc = ? WHERE id = ?",
        (pub_pem, priv_enc, user_id),
    )


def _load_public_key(pem: str):
    """Load an RSA public key from PEM string."""
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    return load_pem_public_key(pem.encode("ascii"))


def _load_private_key(user_row):
    """Load and decrypt a user's RSA private key."""
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    priv_pem = _decrypt_pii(user_row["private_key_enc"])
    return load_pem_private_key(priv_pem.encode("ascii"), password=None)


def _rsa_encrypt(public_key, data: bytes) -> bytes:
    """Encrypt data with RSA-OAEP (SHA-256)."""
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives import hashes
    return public_key.encrypt(
        data,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                      algorithm=hashes.SHA256(), label=None),
    )


def _rsa_decrypt(private_key, ciphertext: bytes) -> bytes:
    """Decrypt data with RSA-OAEP (SHA-256)."""
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives import hashes
    return private_key.decrypt(
        ciphertext,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                      algorithm=hashes.SHA256(), label=None),
    )


def _sharing_encrypt(key: bytes, plaintext: bytes) -> bytes:
    """Encrypt plaintext with AES-256-GCM sharing key.  Returns nonce(12) || ciphertext."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, plaintext, None)
    return nonce + ct


def _sharing_decrypt(key: bytes, blob: bytes) -> bytes:
    """Decrypt blob produced by _sharing_encrypt."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    nonce, ct = blob[:12], blob[12:]
    return AESGCM(key).decrypt(nonce, ct, None)


# --------------- Application factory ------

def load_dotenv(path: str = ".env") -> None:
    """Minimal .env reader (avoids an extra dependency). Real env vars win."""
    p = Path(path)
    if not p.is_file():
        return
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def create_app(test_config: dict | None = None) -> Flask:
    load_dotenv()
    app = Flask(__name__)
    max_mb = int(os.environ.get("MAX_UPLOAD_MB", "100"))
    app.config.update(
        SECRET_KEY=os.environ.get("SECRET_KEY"),
        DATABASE_PATH=os.environ.get("DATABASE_PATH", "instance/vault.db"),
        MAX_UPLOAD_BYTES=max_mb * 1024 * 1024,
        KDF_ITERATIONS=int(os.environ.get("KDF_ITERATIONS", "600000")),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "1") == "1",
        PERMANENT_SESSION_LIFETIME=1800,
        LOGIN_MAX_FAILURES=5, LOGIN_WINDOW_SECONDS=300,
    )
    if test_config:
        app.config.update(test_config)
    if not app.config["SECRET_KEY"]:
        raise RuntimeError("SECRET_KEY is not set. Copy .env.example to .env and set a long random value "
                           "(python -c \"import secrets;print(secrets.token_hex(32))\").")
    app.config["MAX_CONTENT_LENGTH"] = app.config["MAX_UPLOAD_BYTES"] * 3 + 1024 * 1024
    dbm.init_db(app.config["DATABASE_PATH"])
    app.extensions["login_failures"] = {}

    # ------------------------------------------------------------ helpers ---
    def get_db():
        if "db" not in g:
            g.db = dbm.connect(app.config["DATABASE_PATH"])
        return g.db

    @app.teardown_appcontext
    def close_db(_exc):
        conn = g.pop("db", None)
        if conn is not None:
            conn.close()

    def csrf_token() -> str:
        if "_csrf" not in session:
            session["_csrf"] = secrets.token_urlsafe(32)
        return session["_csrf"]

    app.jinja_env.globals["csrf_token"] = csrf_token
    app.jinja_env.globals["CATEGORIES"] = CATEGORIES
    app.jinja_env.globals["ALGORITHM_CHOICES"] = ALGORITHM_CHOICES

    @app.before_request
    def csrf_protect():
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            sent = request.form.get("csrf_token") or request.headers.get("X-CSRFToken", "")
            expected = session.get("_csrf", "")
            if not expected or not hmac.compare_digest(sent.encode(), expected.encode()):
                abort(400, description="CSRF token missing or invalid.")

    @app.after_request
    def security_headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; "
            "font-src https://cdn.jsdelivr.net https://fonts.gstatic.com; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "img-src 'self' data:; frame-ancestors 'none'; form-action 'self'")
        if "user_id" in session:
            resp.headers["Cache-Control"] = "no-store"
        return resp

    def login_required(view):
        from functools import wraps
        @wraps(view)
        def wrapper(*a, **kw):
            if "user_id" not in session:
                return redirect(url_for("login"))
            return view(*a, **kw)
        return wrapper

    def _ensure_keypair(conn, user_id: int) -> None:
        """Lazily generate RSA keys for users who don't have them yet."""
        row = conn.execute("SELECT public_key FROM users WHERE id = ?", (user_id,)).fetchone()
        if row and not row["public_key"]:
            _store_keypair_for_user(conn, user_id)

    def owned_file_or_404(file_id: int, columns: str = "*"):
        row = get_db().execute(f"SELECT {columns} FROM encrypted_files WHERE id = ? AND user_id = ?",
                               (file_id, session["user_id"])).fetchone()
        if row is None:
            abort(404)
        return row

    # ------------------------------------------------------------- errors ---
    def error_page(code: int, msg: str):
        return render_template("error.html", code=code, message=msg), code

    @app.errorhandler(400)
    def e400(e):
        return error_page(400, getattr(e, "description", "Bad request."))

    @app.errorhandler(404)
    def e404(_e):
        return error_page(404, "Halaman atau berkas tidak ditemukan.")

    @app.errorhandler(RequestEntityTooLarge)
    def e413(_e):
        return error_page(413, "Ukuran unggahan melebihi batas yang diizinkan.")

    @app.errorhandler(500)
    def e500(_e):
        return error_page(500, "Terjadi kesalahan internal.")

    # ============================================================ ROUTES ===
    @app.route("/")
    def index():
        return redirect(url_for("dashboard" if "user_id" in session else "login"))

    def too_many_failures(key) -> bool:
        now = time.time()
        fails = [t for t in app.extensions["login_failures"].get(key, [])
                 if now - t < app.config["LOGIN_WINDOW_SECONDS"]]
        app.extensions["login_failures"][key] = fails
        return len(fails) >= app.config["LOGIN_MAX_FAILURES"]

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            key = (username.lower(), request.remote_addr)
            if too_many_failures(key):
                flash("Terlalu banyak percobaan gagal. Coba lagi beberapa menit lagi.", "danger")
                return render_template("login.html"), 429
            user = get_db().execute("SELECT id, username, password_hash FROM users WHERE username = ?",
                                    (username,)).fetchone()
            ok = check_password_hash(user["password_hash"] if user else _DUMMY_HASH, password)
            if user and ok:
                app.extensions["login_failures"].pop(key, None)
                # Ensure RSA key pair exists (lazy migration for pre-sharing users)
                with get_db() as conn:
                    _ensure_keypair(conn, user["id"])
                session.clear()
                session.permanent = True
                session["user_id"], session["username"] = user["id"], user["username"]
                flash("Login berhasil!", "success")
                return redirect(url_for("dashboard"))
            app.extensions["login_failures"].setdefault(key, []).append(time.time())
            flash("Username atau password salah!", "danger")
            return render_template("login.html"), 401
        return render_template("login.html")

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            full_name = " ".join(request.form.get("full_name", "").split())
            email_raw = request.form.get("email", "").strip()
            dob_raw = request.form.get("date_of_birth", "").strip()
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            confirm_password = request.form.get("confirm_password", "")

            errors: list[str] = []
            if not full_name:
                errors.append("Full name is required.")
            elif len(full_name) > MAX_FULL_NAME:
                errors.append(f"Full name must be at most {MAX_FULL_NAME} characters.")
            email_norm = _normalise_email(email_raw)
            if not email_norm:
                errors.append("Email address is required.")
            elif not EMAIL_RE.match(email_norm):
                errors.append("Please enter a valid email address.")
            dob_parsed: date | None = None
            if not dob_raw:
                errors.append("Date of birth is required.")
            else:
                try:
                    dob_parsed = datetime.strptime(dob_raw, "%Y-%m-%d").date()
                    if dob_parsed > date.today():
                        errors.append("Date of birth cannot be in the future.")
                except ValueError:
                    errors.append("Date of birth must be a valid date (YYYY-MM-DD).")
            if not USERNAME_RE.match(username):
                errors.append("Username must be 3-32 characters: letters, numbers, dots, underscores, or hyphens.")
            if len(password) < MIN_PASSWORD:
                errors.append(f"Password must be at least {MIN_PASSWORD} characters.")
            elif len(password) > MAX_PASSWORD:
                errors.append(f"Password must be at most {MAX_PASSWORD} characters.")
            if password != confirm_password:
                errors.append("Passwords do not match.")

            if errors:
                for e in errors:
                    flash(e, "danger")
                return render_template("register.html"), 400

            eh = _email_hmac(email_norm)
            # Generate RSA key pair at registration
            pub_pem, priv_pem = _generate_rsa_keypair()
            priv_enc = _encrypt_pii(priv_pem)

            try:
                with get_db() as conn:
                    if conn.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
                        flash("Username is already taken.", "danger")
                        return render_template("register.html"), 400
                    if eh and conn.execute("SELECT 1 FROM users WHERE email_hash = ?", (eh,)).fetchone():
                        flash("An account with this email address already exists.", "danger")
                        return render_template("register.html"), 400
                    conn.execute(
                        "INSERT INTO users (full_name, email, email_hash, date_of_birth, username, "
                        "password_hash, public_key, private_key_enc) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (_encrypt_pii(full_name), _encrypt_pii(email_norm), eh,
                         _encrypt_pii(dob_raw) if dob_raw else "", username,
                         generate_password_hash(password), pub_pem, priv_enc),
                    )
            except Exception:
                flash("Registration failed. Please try again.", "danger")
                return render_template("register.html"), 400
            else:
                flash("Registration successful! Please sign in.", "success")
                return redirect(url_for("login"))
        return render_template("register.html")

    # --------------------------------------------------- dashboard / files ---
    @app.route("/dashboard", methods=["GET", "POST"])
    @login_required
    def dashboard():
        if request.method == "POST":
            return handle_upload()
        db = get_db()
        rows = db.execute(
            "SELECT id, original_filename, category, mime_type, algorithm, plaintext_size, ciphertext_size, "
            "uploaded_at, group_id FROM encrypted_files WHERE user_id = ? ORDER BY id DESC",
            (session["user_id"],)).fetchall()
        # Count pending incoming share requests for the badge
        pending_count = db.execute(
            "SELECT COUNT(*) as cnt FROM share_requests WHERE owner_id = ? AND status = 'pending'",
            (session["user_id"],)).fetchone()["cnt"]
        return render_template("dashboard.html", files=rows, pending_share_count=pending_count)

    def handle_upload():
        f = request.files.get("file")
        category = request.form.get("file_type", "")
        algorithm = request.form.get("algorithm", "")
        password = request.form.get("password", "")
        if not f or not f.filename or not password:
            flash("Harap lengkapi file dan password enkripsi!", "danger")
            return redirect(url_for("dashboard"))
        if algorithm not in ALGORITHM_CHOICES:
            flash("Algoritma tidak valid.", "danger")
            return redirect(url_for("dashboard"))
        if len(password) < MIN_PASSWORD or len(password) > MAX_PASSWORD:
            flash(f"Password enkripsi minimal {MIN_PASSWORD} karakter.", "danger")
            return redirect(url_for("dashboard"))
        data = f.read(app.config["MAX_UPLOAD_BYTES"] + 1)
        try:
            safe_name, mime = validate_upload(f.filename, f.mimetype, data, category,
                                              app.config["MAX_UPLOAD_BYTES"])
        except UploadError as exc:
            flash(str(exc), "danger")
            return redirect(url_for("dashboard"))
        algos = REQUIRED_TRIO if algorithm == "ALL" else (algorithm,)
        group = uuid.uuid4().hex if algorithm == "ALL" else None
        try:
            with get_db() as conn:
                for algo in algos:
                    env = encrypt_bytes(data, password, algo, app.config["KDF_ITERATIONS"])
                    conn.execute(
                        "INSERT INTO encrypted_files (user_id, group_id, original_filename, category, mime_type, "
                        "algorithm, kdf_iterations, salt, iv, mac, plaintext_size, ciphertext_size, ciphertext) "
                        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (session["user_id"], group, safe_name, category, mime, algo, env.kdf_iterations,
                         env.salt, env.iv, env.mac, len(data), len(env.ciphertext), env.ciphertext))
        except Exception:
            app.logger.exception("encryption/storage failure")
            flash("Gagal mengenkripsi atau menyimpan berkas.", "danger")
            return redirect(url_for("dashboard"))
        flash(f"File berhasil diunggah dan dienkripsi dengan {', '.join(algos)}!", "success")
        return redirect(url_for("dashboard"))

    @app.route("/save-personal-data", methods=["POST"])
    @login_required
    def save_personal_data():
        nik = request.form.get("nik", "").strip()
        nama = request.form.get("nama_lengkap", "").strip()
        tempat_lahir = request.form.get("tempat_lahir", "").strip()
        tanggal_lahir = request.form.get("tanggal_lahir", "").strip()
        jenis_kelamin = request.form.get("jenis_kelamin", "").strip()
        golongan_darah = request.form.get("golongan_darah", "-").strip()
        alamat = request.form.get("alamat", "").strip()
        rt_rw = request.form.get("rt_rw", "").strip()
        kel_desa = request.form.get("kel_desa", "").strip()
        kecamatan = request.form.get("kecamatan", "").strip()
        kabupaten_kota = request.form.get("kabupaten_kota", "").strip()
        provinsi = request.form.get("provinsi", "").strip()
        agama = request.form.get("agama", "").strip()
        status_perkawinan = request.form.get("status_perkawinan", "").strip()
        pekerjaan = request.form.get("pekerjaan", "").strip()
        kewarganegaraan = request.form.get("kewarganegaraan", "WNI").strip()
        masa_berlaku = request.form.get("masa_berlaku", "SEUMUR HIDUP").strip()
        nomor_asuransi = request.form.get("nomor_asuransi", "").strip()
        jenis_asuransi = request.form.get("jenis_asuransi", "").strip()
        algorithm = request.form.get("algorithm", "")
        password = request.form.get("password", "")
        return_to = request.form.get("return_to", "dashboard")
        redirect_target = (url_for("category_view", category_key="id_card")
                           if return_to == "category" else url_for("dashboard"))
        if not nik or not nama or not password:
            flash("Harap lengkapi NIK, Nama Lengkap, dan Password enkripsi!", "danger")
            return redirect(redirect_target)
        clean_nik = re.sub(r"\D", "", nik)
        if len(clean_nik) < 8 or len(clean_nik) > 20:
            flash("Nomor Induk Kependudukan (NIK) tidak valid (harus berupa 8-20 digit angka).", "danger")
            return redirect(redirect_target)
        if algorithm not in ALGORITHM_CHOICES:
            flash("Algoritma tidak valid.", "danger")
            return redirect(redirect_target)
        if len(password) < MIN_PASSWORD or len(password) > MAX_PASSWORD:
            flash(f"Password enkripsi minimal {MIN_PASSWORD} karakter.", "danger")
            return redirect(redirect_target)
        foto_data_uri = None
        foto_file = request.files.get("foto_ktp")
        if foto_file and foto_file.filename:
            foto_bytes = foto_file.read(5 * 1024 * 1024)
            if len(foto_bytes) > 0:
                ext = os.path.splitext(foto_file.filename)[1].lower()
                if ext in (".jpg", ".jpeg", ".png") and _magic_ok(ext, foto_bytes[:32]):
                    mime = "image/png" if ext == ".png" else "image/jpeg"
                    b64 = base64.b64encode(foto_bytes).decode("ascii")
                    foto_data_uri = f"data:{mime};base64,{b64}"
        ktp_data = {
            "record_type": "ktp_identity_insurance", "nik": clean_nik, "nama_lengkap": nama,
            "tempat_lahir": tempat_lahir, "tanggal_lahir": tanggal_lahir, "jenis_kelamin": jenis_kelamin,
            "golongan_darah": golongan_darah,
            "alamat": {"jalan": alamat, "rt_rw": rt_rw, "kel_desa": kel_desa,
                       "kecamatan": kecamatan, "kabupaten_kota": kabupaten_kota, "provinsi": provinsi},
            "agama": agama, "status_perkawinan": status_perkawinan, "pekerjaan": pekerjaan,
            "kewarganegaraan": kewarganegaraan, "masa_berlaku": masa_berlaku,
            "asuransi": {"nomor_kartu": nomor_asuransi, "penyedia": jenis_asuransi},
            "foto_ktp": foto_data_uri,
            "compliance": "UU No. 27 Tahun 2022 (UU PDP) & GDPR Art. 9 (Data Pribadi Spesifik)",
            "encrypted_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        raw_bytes = json.dumps(ktp_data, indent=2, ensure_ascii=False).encode("utf-8")
        clean_nama_part = sanitize_filename(nama.replace(" ", "_"))
        safe_name = f"KTP_{clean_nik}_{clean_nama_part}.json"
        if len(safe_name) > 100:
            safe_name = f"KTP_{clean_nik}.json"
        algos = REQUIRED_TRIO if algorithm == "ALL" else (algorithm,)
        group = uuid.uuid4().hex if algorithm == "ALL" else None
        try:
            with get_db() as conn:
                for algo in algos:
                    env = encrypt_bytes(raw_bytes, password, algo, app.config["KDF_ITERATIONS"])
                    conn.execute(
                        "INSERT INTO encrypted_files (user_id, group_id, original_filename, category, mime_type, "
                        "algorithm, kdf_iterations, salt, iv, mac, plaintext_size, ciphertext_size, ciphertext) "
                        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (session["user_id"], group, safe_name, "id_card", "application/json", algo,
                         env.kdf_iterations, env.salt, env.iv, env.mac, len(raw_bytes),
                         len(env.ciphertext), env.ciphertext))
        except Exception:
            app.logger.exception("personal data encryption/storage failure")
            flash("Gagal mengenkripsi atau menyimpan data pribadi KTP.", "danger")
            return redirect(redirect_target)
        flash(f"Data pribadi KTP ({nama}) berhasil dienkripsi dengan {', '.join(algos)} dan disimpan aman ke vault!", "success")
        return redirect(redirect_target)

    @app.route("/decrypt-view/<int:file_id>", methods=["POST"])
    @login_required
    def decrypt_view(file_id: int):
        row = owned_file_or_404(file_id)
        password = request.form.get("password", "")
        if not password:
            return jsonify({"success": False, "message": "Password diperlukan untuk mendekripsi."}), 400
        try:
            env = Envelope(row["algorithm"], row["kdf_iterations"], bytes(row["salt"]), bytes(row["iv"]),
                           bytes(row["ciphertext"]), bytes(row["mac"]))
            plaintext = decrypt_bytes(env, password)
            if len(plaintext) != row["plaintext_size"]:
                raise DecryptionError("size mismatch")
        except Exception:
            return jsonify({"success": False, "message": "Password salah atau berkas terkorupsi!"}), 400
        if row["mime_type"] == "application/json" or row["original_filename"].lower().endswith(".json"):
            try:
                parsed = json.loads(plaintext.decode("utf-8"))
                return jsonify({"success": True, "is_ktp": parsed.get("record_type") == "ktp_identity_insurance",
                                "data": parsed, "filename": row["original_filename"], "algorithm": row["algorithm"],
                                "category": row["category"], "uploaded_at": row["uploaded_at"]})
            except Exception:
                pass
        if row["mime_type"] in ("image/png", "image/jpeg") or row["original_filename"].lower().endswith((".png", ".jpg", ".jpeg")):
            b64 = base64.b64encode(plaintext).decode("ascii")
            return jsonify({"success": True, "is_image": True, "mime": row["mime_type"],
                            "data_uri": f"data:{row['mime_type']};base64,{b64}",
                            "filename": row["original_filename"], "algorithm": row["algorithm"],
                            "uploaded_at": row["uploaded_at"]})
        return jsonify({"success": True, "is_other": True, "filename": row["original_filename"],
                        "algorithm": row["algorithm"], "mime": row["mime_type"], "size": len(plaintext),
                        "uploaded_at": row["uploaded_at"], "message": "Berkas berhasil didekripsi utuh di memori."})

    @app.route("/decrypt/<int:file_id>", methods=["POST"])
    @login_required
    def decrypt_file(file_id: int):
        row = owned_file_or_404(file_id)
        password = request.form.get("password", "")
        try:
            env = Envelope(row["algorithm"], row["kdf_iterations"], bytes(row["salt"]), bytes(row["iv"]),
                           bytes(row["ciphertext"]), bytes(row["mac"]))
            plaintext = decrypt_bytes(env, password)
            if len(plaintext) != row["plaintext_size"]:
                raise DecryptionError("size mismatch")
        except Exception:
            flash("Password salah atau file terkorupsi!", "danger")
            return redirect(url_for("dashboard"))
        return send_file(io.BytesIO(plaintext), as_attachment=True, download_name=row["original_filename"],
                         mimetype=row["mime_type"])

    @app.route("/files/<int:file_id>/meta")
    @login_required
    def file_meta(file_id: int):
        row = owned_file_or_404(
            file_id, "id, original_filename, category, mime_type, algorithm, kdf, kdf_iterations, "
                     "plaintext_size, ciphertext_size, uploaded_at, group_id")
        return jsonify(dict(row))

    @app.route("/files/<int:file_id>/delete", methods=["POST"])
    @login_required
    def delete_file(file_id: int):
        owned_file_or_404(file_id, "id")
        with get_db() as conn:
            conn.execute("DELETE FROM encrypted_files WHERE id = ? AND user_id = ?", (file_id, session["user_id"]))
        flash("Berkas dihapus.", "success")
        return redirect(url_for("dashboard"))

    @app.route("/logout", methods=["POST"])
    def logout():
        session.clear()
        return redirect(url_for("login"))

    @app.route("/category/<category_key>")
    @login_required
    def category_view(category_key):
        if category_key not in CATEGORIES:
            abort(404)
        rows = get_db().execute(
            "SELECT id, original_filename, category, mime_type, algorithm, plaintext_size, ciphertext_size, uploaded_at, group_id "
            "FROM encrypted_files WHERE user_id = ? AND category = ? ORDER BY id DESC",
            (session["user_id"], category_key)).fetchall()
        return render_template("category.html", files=rows, category_key=category_key,
                               category_label=CATEGORIES[category_key])

    # ═══════════════════ ASSIGNMENT 2: DATA SHARING ═══════════════════════

    @app.route("/sharing")
    @login_required
    def sharing():
        db = get_db()
        uid = session["user_id"]
        # Ensure current user has RSA keys
        with db as conn:
            _ensure_keypair(conn, uid)
        incoming = db.execute(
            "SELECT sr.*, u.username AS requester_name FROM share_requests sr "
            "JOIN users u ON u.id = sr.requester_id WHERE sr.owner_id = ? ORDER BY sr.id DESC",
            (uid,)).fetchall()
        outgoing = db.execute(
            "SELECT sr.*, u.username AS owner_name FROM share_requests sr "
            "JOIN users u ON u.id = sr.owner_id WHERE sr.requester_id = ? ORDER BY sr.id DESC",
            (uid,)).fetchall()
        shared_with_me = db.execute(
            "SELECT sf.*, u.username AS owner_name FROM shared_files sf "
            "JOIN users u ON u.id = sf.owner_id WHERE sf.recipient_id = ? ORDER BY sf.id DESC",
            (uid,)).fetchall()
        shared_by_me = db.execute(
            "SELECT sf.*, u.username AS recipient_name FROM shared_files sf "
            "JOIN users u ON u.id = sf.recipient_id WHERE sf.owner_id = ? ORDER BY sf.id DESC",
            (uid,)).fetchall()
        return render_template("sharing.html", incoming=incoming, outgoing=outgoing,
                               shared_with_me=shared_with_me, shared_by_me=shared_by_me)

    @app.route("/sharing/request", methods=["POST"])
    @login_required
    def sharing_request():
        owner_username = request.form.get("owner_username", "").strip()
        message = request.form.get("message", "").strip()[:500]
        if not owner_username:
            flash("Please enter a username to request access from.", "danger")
            return redirect(url_for("sharing"))
        db = get_db()
        owner = db.execute("SELECT id, username FROM users WHERE username = ?", (owner_username,)).fetchone()
        if not owner:
            flash("User not found.", "danger")
            return redirect(url_for("sharing"))
        if owner["id"] == session["user_id"]:
            flash("You cannot request access to your own files.", "danger")
            return redirect(url_for("sharing"))
        # Check for existing pending request
        existing = db.execute(
            "SELECT 1 FROM share_requests WHERE requester_id = ? AND owner_id = ? AND status = 'pending'",
            (session["user_id"], owner["id"])).fetchone()
        if existing:
            flash("You already have a pending request to this user.", "danger")
            return redirect(url_for("sharing"))
        with db as conn:
            conn.execute("INSERT INTO share_requests (requester_id, owner_id, message) VALUES (?, ?, ?)",
                         (session["user_id"], owner["id"], message))
        flash(f"Share request sent to {owner['username']}.", "success")
        return redirect(url_for("sharing"))

    @app.route("/sharing/respond/<int:request_id>", methods=["POST"])
    @login_required
    def sharing_respond(request_id: int):
        """Reject a share request."""
        db = get_db()
        sr = db.execute("SELECT * FROM share_requests WHERE id = ? AND owner_id = ?",
                        (request_id, session["user_id"])).fetchone()
        if not sr or sr["status"] != "pending":
            abort(404)
        action = request.form.get("action", "")
        if action == "reject":
            with db as conn:
                conn.execute("UPDATE share_requests SET status = 'rejected', responded_at = ? WHERE id = ?",
                             (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), request_id))
            flash("Share request rejected.", "success")
        return redirect(url_for("sharing"))

    @app.route("/sharing/approve/<int:request_id>", methods=["GET", "POST"])
    @login_required
    def sharing_approve(request_id: int):
        """Approve a share request: select a file, enter its password, and share."""
        db = get_db()
        sr = db.execute(
            "SELECT sr.*, u.username AS requester_name FROM share_requests sr "
            "JOIN users u ON u.id = sr.requester_id WHERE sr.id = ? AND sr.owner_id = ?",
            (request_id, session["user_id"])).fetchone()
        if not sr or sr["status"] != "pending":
            abort(404)

        if request.method == "GET":
            files = db.execute(
                "SELECT id, original_filename, category, mime_type, algorithm, plaintext_size, uploaded_at "
                "FROM encrypted_files WHERE user_id = ? ORDER BY id DESC",
                (session["user_id"],)).fetchall()
            return render_template("sharing_approve.html", sr=sr, files=files)

        # POST: approve and share
        file_id = request.form.get("file_id", type=int)
        file_password = request.form.get("file_password", "")
        if not file_id or not file_password:
            flash("Please select a file and enter its encryption password.", "danger")
            return redirect(url_for("sharing_approve", request_id=request_id))

        # Verify file belongs to current user
        file_row = db.execute("SELECT * FROM encrypted_files WHERE id = ? AND user_id = ?",
                              (file_id, session["user_id"])).fetchone()
        if not file_row:
            flash("File not found.", "danger")
            return redirect(url_for("sharing_approve", request_id=request_id))

        # Decrypt the original file
        try:
            env = Envelope(file_row["algorithm"], file_row["kdf_iterations"],
                           bytes(file_row["salt"]), bytes(file_row["iv"]),
                           bytes(file_row["ciphertext"]), bytes(file_row["mac"]))
            plaintext = decrypt_bytes(env, file_password)
            if len(plaintext) != file_row["plaintext_size"]:
                raise DecryptionError("size mismatch")
        except Exception:
            flash("Wrong file encryption password. Please try again.", "danger")
            return redirect(url_for("sharing_approve", request_id=request_id))

        # Get requester's public key
        requester = db.execute("SELECT public_key FROM users WHERE id = ?",
                               (sr["requester_id"],)).fetchone()
        if not requester or not requester["public_key"]:
            flash("The requesting user does not have a public key yet. They need to log in first.", "danger")
            return redirect(url_for("sharing_approve", request_id=request_id))

        # Generate sharing key, re-encrypt file, encrypt sharing key
        sharing_key = os.urandom(32)  # AES-256
        encrypted_content = _sharing_encrypt(sharing_key, plaintext)
        pub_key = _load_public_key(requester["public_key"])
        sharing_key_enc = base64.b64encode(_rsa_encrypt(pub_key, sharing_key)).decode("ascii")
        sharing_key_stored = _encrypt_pii(base64.b64encode(sharing_key).decode("ascii"))

        with db as conn:
            conn.execute(
                "INSERT INTO shared_files (share_request_id, owner_id, recipient_id, original_file_id, "
                "original_filename, mime_type, category, sharing_key_enc, sharing_key_stored, "
                "encrypted_content, plaintext_size) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (request_id, session["user_id"], sr["requester_id"], file_id,
                 file_row["original_filename"], file_row["mime_type"], file_row["category"],
                 sharing_key_enc, sharing_key_stored, encrypted_content, len(plaintext)))
            conn.execute("UPDATE share_requests SET status = 'approved', responded_at = ? WHERE id = ?",
                         (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), request_id))

        # Show the encrypted sharing key for external delivery
        flash("File shared successfully! Copy the encrypted key below and send it to the recipient via email or messaging.", "success")
        return render_template("sharing_key.html", sharing_key_enc=sharing_key_enc,
                               requester_name=sr["requester_name"],
                               filename=file_row["original_filename"])

    @app.route("/sharing/decrypt/<int:shared_file_id>", methods=["POST"])
    @login_required
    def sharing_decrypt(shared_file_id: int):
        """Decrypt a shared file using the externally-received encrypted sharing key."""
        db = get_db()
        sf = db.execute("SELECT * FROM shared_files WHERE id = ? AND recipient_id = ?",
                        (shared_file_id, session["user_id"])).fetchone()
        if not sf:
            abort(404)

        encrypted_key_b64 = request.form.get("encrypted_key", "").strip()
        if not encrypted_key_b64:
            flash("Please paste the encrypted sharing key you received.", "danger")
            return redirect(url_for("sharing"))

        try:
            # Verify the pasted key matches what's stored (prevents tampering)
            if encrypted_key_b64 != sf["sharing_key_enc"]:
                raise ValueError("Key mismatch")
            # Decrypt sharing key with recipient's private key
            user_row = db.execute("SELECT private_key_enc FROM users WHERE id = ?",
                                  (session["user_id"],)).fetchone()
            priv_key = _load_private_key(user_row)
            sharing_key = _rsa_decrypt(priv_key, base64.b64decode(encrypted_key_b64))
            # Decrypt the shared file content
            plaintext = _sharing_decrypt(sharing_key, bytes(sf["encrypted_content"]))
            if len(plaintext) != sf["plaintext_size"]:
                raise ValueError("size mismatch")
        except Exception:
            flash("Invalid or incorrect sharing key.", "danger")
            return redirect(url_for("sharing"))

        # Return file as download
        return send_file(io.BytesIO(plaintext), as_attachment=True,
                         download_name=sf["original_filename"], mimetype=sf["mime_type"])

    @app.route("/sharing/view/<int:shared_file_id>", methods=["POST"])
    @login_required
    def sharing_view(shared_file_id: int):
        """View a shared file inline (JSON for AJAX) using the encrypted sharing key."""
        db = get_db()
        sf = db.execute("SELECT * FROM shared_files WHERE id = ? AND recipient_id = ?",
                        (shared_file_id, session["user_id"])).fetchone()
        if not sf:
            return jsonify({"success": False, "message": "Shared file not found."}), 404

        encrypted_key_b64 = request.form.get("encrypted_key", "").strip()
        if not encrypted_key_b64:
            return jsonify({"success": False, "message": "Encrypted sharing key is required."}), 400

        try:
            if encrypted_key_b64 != sf["sharing_key_enc"]:
                raise ValueError("Key mismatch")
            user_row = db.execute("SELECT private_key_enc FROM users WHERE id = ?",
                                  (session["user_id"],)).fetchone()
            priv_key = _load_private_key(user_row)
            sharing_key = _rsa_decrypt(priv_key, base64.b64decode(encrypted_key_b64))
            plaintext = _sharing_decrypt(sharing_key, bytes(sf["encrypted_content"]))
            if len(plaintext) != sf["plaintext_size"]:
                raise ValueError("size mismatch")
        except Exception:
            return jsonify({"success": False, "message": "Invalid or incorrect sharing key."}), 400

        return jsonify({"success": True, "filename": sf["original_filename"],
                        "mime": sf["mime_type"], "size": len(plaintext),
                        "message": "File decrypted successfully in memory."})

    # ═══════════════════ ASSIGNMENT 3: DIGITAL SIGNATURE ═══════════════════
    register_signature_routes(app, get_db, login_required, owned_file_or_404,
                              _load_private_key, _rsa_decrypt, _sharing_decrypt)

    return app


if __name__ == "__main__":
    create_app().run(host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", "5000")), debug=False)
