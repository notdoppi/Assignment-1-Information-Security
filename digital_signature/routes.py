"""Flask routes for Assignment 3, plugged into the existing application."""
from __future__ import annotations

import base64
import io
import os
from pathlib import Path

from flask import abort, flash, redirect, render_template, request, send_file, session, url_for
from cryptography.hazmat.primitives.serialization import Encoding

from database import db as dbm
from uploads import sanitize_filename
from vault_crypto import DecryptionError, Envelope, decrypt_bytes, encrypt_bytes

from . import keys
from .pdf_signer import SigningError, sign_pdf
from .pdf_verifier import verify_pdf

SCHEMA = Path(__file__).with_name("schema.sql")
MIN_PASSPHRASE, MAX_PASSPHRASE = 8, 256


def register_signature_routes(app, get_db, login_required, owned_file_or_404,
                              load_sharing_private_key, rsa_decrypt, sharing_decrypt) -> None:
    conn = dbm.connect(app.config["DATABASE_PATH"])
    with conn:
        conn.executescript(SCHEMA.read_text(encoding="utf-8"))
    conn.close()

    # ------------------------------------------------------------- helpers ---
    def active_key():
        return get_db().execute("SELECT * FROM signing_keys WHERE user_id = ? AND retired_at IS NULL",
                                (session["user_id"],)).fetchone()

    def lookup_signer(fp: str) -> str | None:
        row = get_db().execute("SELECT u.username FROM signing_keys k JOIN users u ON u.id = k.user_id "
                               "WHERE k.fingerprint = ?", (fp,)).fetchone()
        return row["username"] if row else None

    def new_passphrase_error(passphrase: str, confirm: str) -> str:
        if not MIN_PASSPHRASE <= len(passphrase) <= MAX_PASSPHRASE:
            return f"Passphrase tanda tangan minimal {MIN_PASSPHRASE} karakter."
        if passphrase != confirm:
            return "Konfirmasi passphrase tidak sama."
        return ""

    def create_key(passphrase: str) -> None:
        pem, fp, env = keys.generate_identity(session["username"], passphrase, app.config["KDF_ITERATIONS"])
        with get_db() as db:
            db.execute("UPDATE signing_keys SET retired_at = strftime('%Y-%m-%dT%H:%M:%SZ','now'), "
                       "private_key_enc = x'' WHERE user_id = ? AND retired_at IS NULL", (session["user_id"],))
            db.execute("INSERT INTO signing_keys (user_id, certificate_pem, fingerprint, kdf_iterations, "
                       "salt, iv, private_key_enc) VALUES (?,?,?,?,?,?,?)",
                       (session["user_id"], pem, fp, env.kdf_iterations, env.salt, env.iv, env.ciphertext))

    def pdf_file_or_404(file_id: int):
        row = owned_file_or_404(file_id)
        if row["mime_type"] != "application/pdf":
            abort(404)
        return row

    def decrypt_row(row, password: str) -> bytes:
        env = Envelope(row["algorithm"], row["kdf_iterations"], bytes(row["salt"]), bytes(row["iv"]),
                       bytes(row["ciphertext"]), bytes(row["mac"]))
        plaintext = decrypt_bytes(env, password)
        if len(plaintext) != row["plaintext_size"]:
            raise DecryptionError("size mismatch")
        return plaintext

    def show_report(data: bytes, filename: str, owner_username: str | None = None):
        return render_template("signature/result.html", report=verify_pdf(data, lookup_signer),
                               filename=filename, owner_username=owner_username)

    # -------------------------------------------------------------- routes ---
    @app.route("/signature")
    @login_required
    def signature_hub():
        files = get_db().execute(
            "SELECT id, original_filename, algorithm, plaintext_size, uploaded_at FROM encrypted_files "
            "WHERE user_id = ? AND mime_type = 'application/pdf' ORDER BY id DESC",
            (session["user_id"],)).fetchall()
        return render_template("signature/hub.html", key=active_key(), files=files)

    @app.route("/signature/keys", methods=["POST"])
    @login_required
    def signature_generate_key():
        passphrase = request.form.get("passphrase", "")
        error = new_passphrase_error(passphrase, request.form.get("confirm", ""))
        if active_key() and request.form.get("replace") != "yes":
            error = "Centang persetujuan untuk mengganti key pair yang lama."
        if error:
            flash(error, "danger")
        else:
            create_key(passphrase)
            flash("Key pair tanda tangan berhasil dibuat.", "success")
        return redirect(url_for("signature_hub"))

    @app.route("/signature/certificate")
    @login_required
    def signature_certificate():
        key = active_key()
        if not key:
            abort(404)
        der = keys.load_certificate(key["certificate_pem"]).public_bytes(Encoding.DER)
        return send_file(io.BytesIO(der), as_attachment=True, mimetype="application/pkix-cert",
                         download_name=f"{session['username']}_healthvault.cer")

    @app.route("/signature/sign/<int:file_id>", methods=["GET", "POST"])
    @login_required
    def signature_sign(file_id: int):
        row = pdf_file_or_404(file_id)       # only the owner can reach this
        key = active_key()

        def form(message: str = "", status: int = 200):
            if message:
                flash(message, "danger")
            return render_template("signature/sign.html", file=row, key=active_key()), status

        if request.method == "GET":
            return form()
        password = request.form.get("file_password", "")
        passphrase = request.form.get("passphrase", "")
        reason = request.form.get("reason", "").strip()[:200]
        if not key:
            error = new_passphrase_error(passphrase, request.form.get("confirm", ""))
            if error:
                return form(error, 400)
        try:
            plaintext = decrypt_row(row, password)
        except Exception:
            return form("Password enkripsi berkas salah atau berkas terkorupsi.", 400)
        if not key:                          # generate one on first use
            create_key(passphrase)
            key = active_key()
        try:
            envelope = Envelope("AES-GCM", key["kdf_iterations"], bytes(key["salt"]), bytes(key["iv"]),
                                bytes(key["private_key_enc"]), b"")
            private_key = keys.unlock_private_key(envelope, passphrase)
        except DecryptionError:
            return form("Passphrase tanda tangan salah.", 400)
        certificate = keys.load_certificate(key["certificate_pem"])
        try:
            signed = sign_pdf(plaintext, private_key, certificate, session["username"], reason)
        except SigningError as exc:
            return form(str(exc), 400)
        # never store a signature that our own verifier rejects
        if verify_pdf(signed, lookup_signer).status != "valid":
            app.logger.error("freshly signed PDF failed verification (file %s)", file_id)
            return form("Gagal menandatangani: hasil tidak lolos verifikasi.", 500)

        stem = os.path.splitext(row["original_filename"])[0]
        name = sanitize_filename(f"{stem[:100]}_signed.pdf")
        env = encrypt_bytes(signed, password, row["algorithm"], app.config["KDF_ITERATIONS"])
        with get_db() as db:
            new_id = db.execute(
                "INSERT INTO encrypted_files (user_id, original_filename, category, mime_type, algorithm, "
                "kdf_iterations, salt, iv, mac, plaintext_size, ciphertext_size, ciphertext) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (session["user_id"], name, row["category"], row["mime_type"], row["algorithm"],
                 env.kdf_iterations, env.salt, env.iv, env.mac, len(signed), len(env.ciphertext),
                 env.ciphertext)).lastrowid
        return render_template("signature/signed.html", file_id=new_id, filename=name)

    @app.route("/signature/verify", methods=["POST"])
    @login_required
    def signature_verify_upload():
        upload = request.files.get("file")
        if not upload or not upload.filename:
            flash("Pilih berkas PDF yang akan diverifikasi.", "danger")
            return redirect(url_for("signature_hub"))
        data = upload.read(app.config["MAX_UPLOAD_BYTES"] + 1)
        if len(data) > app.config["MAX_UPLOAD_BYTES"] or not data.startswith(b"%PDF-"):
            flash("Berkas harus PDF dan tidak melebihi batas ukuran.", "danger")
            return redirect(url_for("signature_hub"))
        return show_report(data, sanitize_filename(upload.filename))   # not stored

    @app.route("/signature/verify/<int:file_id>", methods=["GET", "POST"])
    @login_required
    def signature_verify_file(file_id: int):
        row = pdf_file_or_404(file_id)
        if request.method == "GET":
            return render_template("signature/verify_file.html", file=row)
        try:
            plaintext = decrypt_row(row, request.form.get("file_password", ""))
        except Exception:
            flash("Password enkripsi berkas salah atau berkas terkorupsi.", "danger")
            return render_template("signature/verify_file.html", file=row), 400
        return show_report(plaintext, row["original_filename"], session["username"])

    @app.route("/signature/verify-shared/<int:shared_file_id>", methods=["POST"])
    @login_required
    def signature_verify_shared(shared_file_id: int):
        """Recipient of an Assignment 2 share checks the owner's signature."""
        db = get_db()
        shared = db.execute(
            "SELECT sf.*, u.username AS owner_name FROM shared_files sf JOIN users u ON u.id = sf.owner_id "
            "WHERE sf.id = ? AND sf.recipient_id = ?", (shared_file_id, session["user_id"])).fetchone()
        if not shared:
            abort(404)
        pasted = request.form.get("encrypted_key", "").strip()
        try:
            if pasted != shared["sharing_key_enc"]:
                raise ValueError("key mismatch")
            user = db.execute("SELECT private_key_enc FROM users WHERE id = ?", (session["user_id"],)).fetchone()
            sharing_key = rsa_decrypt(load_sharing_private_key(user), base64.b64decode(pasted))
            plaintext = sharing_decrypt(sharing_key, bytes(shared["encrypted_content"]))
        except Exception:
            flash("Invalid or incorrect sharing key.", "danger")
            return redirect(url_for("sharing"))
        return show_report(plaintext, shared["original_filename"], shared["owner_name"])
