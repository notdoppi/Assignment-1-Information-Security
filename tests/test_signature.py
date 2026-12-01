"""Assignment 3: PDF digital signature tests (crypto core + web flow)."""
import io
import re
import unittest
from unittest import mock

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from pypdf import PdfReader, PdfWriter

from digital_signature import SigningError, keys, rsa_pkcs1, sign_pdf, verify_pdf
from tests.test_webapp import Base as WebBase

PASS = "sign-passphrase-1"
FPW = "file-pass-1234"


def make_pdf(pages: int = 1) -> bytes:
    writer = PdfWriter()
    for _ in range(pages):
        writer.add_blank_page(width=300, height=300)
    out = io.BytesIO()
    writer.write(out)
    return out.getvalue()


def make_identity(name="alice"):
    pem, fp, env = keys.generate_identity(name, PASS, 1000)
    return keys.unlock_private_key(env, PASS), keys.load_certificate(pem), fp


class RSA(unittest.TestCase):
    def test_own_padding_matches_reference_library(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        mine = rsa_pkcs1.sign(key, b"message")
        # PKCS#1 v1.5 is deterministic, so the bytes must be identical
        self.assertEqual(mine, key.sign(b"message", padding.PKCS1v15(), hashes.SHA256()))
        self.assertTrue(rsa_pkcs1.verify(key.public_key(), b"message", mine))
        self.assertFalse(rsa_pkcs1.verify(key.public_key(), b"messagf", mine))


class PdfCore(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key, cls.cert, cls.fp = make_identity()
        cls.original = make_pdf(2)
        cls.signed = sign_pdf(cls.original, cls.key, cls.cert, "alice", "setuju")

    def status(self, data, known=True):
        return verify_pdf(data, lambda f: "alice" if known and f == self.fp else None).status

    def test_valid_and_original_bytes_preserved(self):
        self.assertTrue(self.signed.startswith(self.original))
        self.assertEqual(self.status(self.signed), "valid")
        self.assertEqual(len(PdfReader(io.BytesIO(self.signed)).pages), 2)

    def test_unsigned_and_unknown_signer(self):
        self.assertEqual(self.status(self.original), "unsigned")
        self.assertEqual(self.status(self.signed, known=False), "valid_unknown")

    def test_changed_byte_is_invalid(self):
        data = bytearray(self.signed)
        at = data.index(b"/MediaBox") + 1
        data[at] = ord("m")
        self.assertNotIn(self.status(bytes(data)), ("valid", "valid_unknown"))
        data = bytearray(self.signed)
        data[7] = ord("4") if data[7] != ord("4") else ord("5")      # PDF version digit
        self.assertEqual(self.status(bytes(data)), "invalid")

    def test_changed_signature_is_invalid(self):
        data = bytearray(self.signed)
        at = data.index(b"/Contents <") + len(b"/Contents <") + 700
        data[at] = ord("1") if data[at] == ord("0") else ord("0")
        self.assertEqual(self.status(bytes(data)), "invalid")

    def test_appended_update_is_detected(self):
        self.assertEqual(self.status(self.signed + b"% appended\n"), "modified")
        writer = PdfWriter(PdfReader(io.BytesIO(self.signed)), incremental=True)
        writer.pages[0].rotate(90)
        out = io.BytesIO()
        writer.write(out)
        self.assertEqual(self.status(out.getvalue()), "modified")

    def test_byterange_manipulation_is_rejected(self):
        match = re.search(rb"/ByteRange \[0 (\d+) (\d+) (\d+)", self.signed)
        data = bytearray(self.signed)
        end = match.start(3)
        data[end:match.end(3)] = str(int(match[3]) - 1).rjust(len(match[3]), "0").encode()
        self.assertEqual(self.status(bytes(data)), "invalid")

    def test_refuses_second_signature_and_garbage(self):
        for data in (self.signed, b"%PDF-1.7\njunk", b"not a pdf"):
            with self.assertRaises(SigningError):
                sign_pdf(data, self.key, self.cert, "alice")


class WebFlow(WebBase):
    def setUp(self):
        super().setUp()
        self.signup_login(self.c, "alice")
        self.pdf = make_pdf()
        self.upload(self.c, "hasil.pdf", self.pdf)
        self.file_id = self.rows()[0]["id"]

    def post(self, client, url, **data):
        data["csrf_token"] = self.token(client, "/signature")
        return client.post(url, data=data, content_type="multipart/form-data")

    def sign(self, **override):
        data = dict(file_password=FPW, passphrase=PASS, confirm=PASS)
        data.update(override)
        return self.post(self.c, f"/signature/sign/{self.file_id}", **data)

    def download(self, file_id):
        return self.post(self.c, f"/decrypt/{file_id}", password=FPW).data

    def test_key_generated_on_first_sign_then_verify_everywhere(self):
        self.assertEqual(self.rows("SELECT * FROM signing_keys"), [])
        self.assertEqual(self.sign(reason="ok").status_code, 200)
        key = self.rows("SELECT * FROM signing_keys")[0]
        self.assertNotIn(b"PRIVATE", bytes(key["private_key_enc"]))
        original, signed_row = self.rows()
        self.assertEqual(signed_row["original_filename"], "hasil_signed.pdf")
        signed = self.download(signed_row["id"])
        self.assertTrue(signed.startswith(self.pdf))
        for response in (self.post(self.c, f"/signature/verify/{signed_row['id']}", file_password=FPW),
                         self.post(self.c, "/signature/verify", file=(io.BytesIO(signed), "x.pdf"))):
            self.assertIn("Terdaftar di Health Vault", response.get_data(as_text=True))
            self.assertIn("text-bg-success", response.get_data(as_text=True))
        for page in ("/dashboard", "/category/document", "/signature"):
            self.assertIn(f"/signature/sign/{self.file_id}", self.c.get(page).get_data(as_text=True))
        self.assertEqual(self.c.get("/signature/certificate").status_code, 200)

    def test_wrong_passwords_store_nothing(self):
        self.assertEqual(self.sign(file_password="wrong-password").status_code, 400)
        self.assertEqual(self.rows("SELECT * FROM signing_keys"), [])
        self.assertEqual(self.sign(confirm="different-1").status_code, 400)
        self.post(self.c, "/signature/keys", passphrase=PASS, confirm=PASS)
        self.assertEqual(self.sign(passphrase="wrong-passphrase").status_code, 400)
        self.assertEqual(len(self.rows()), 1)

    def test_replacing_key_wipes_old_private_key_but_keeps_old_signatures(self):
        self.sign()
        signed = self.download(self.rows()[1]["id"])
        self.post(self.c, "/signature/keys", passphrase=PASS, confirm=PASS)            # no consent
        self.assertEqual(len(self.rows("SELECT * FROM signing_keys")), 1)
        self.post(self.c, "/signature/keys", passphrase=PASS, confirm=PASS, replace="yes")
        old, new = self.rows("SELECT * FROM signing_keys ORDER BY id")
        self.assertEqual(bytes(old["private_key_enc"]), b"")
        self.assertIsNotNone(old["retired_at"])
        self.assertIsNone(new["retired_at"])
        page = self.post(self.c, "/signature/verify", file=(io.BytesIO(signed), "x.pdf"))
        self.assertIn("Terdaftar di Health Vault", page.get_data(as_text=True))

    def test_only_owner_can_sign(self):
        bob = self.app.test_client()
        self.signup_login(bob, "bob")
        self.assertEqual(bob.get(f"/signature/sign/{self.file_id}").status_code, 404)
        r = self.post(bob, f"/signature/sign/{self.file_id}", file_password=FPW, passphrase=PASS, confirm=PASS)
        self.assertEqual(r.status_code, 404)
        self.assertEqual(self.post(bob, f"/signature/verify/{self.file_id}", file_password=FPW).status_code, 404)
        self.assertEqual(self.app.test_client().get("/signature").status_code, 302)

    def test_recipient_of_shared_file_verifies_owner_signature(self):
        self.sign()
        signed_id = self.rows()[1]["id"]
        bob = self.app.test_client()
        self.signup_login(bob, "bob")
        self.post(bob, "/sharing/request", owner_username="alice")
        request_id = self.rows("SELECT id FROM share_requests")[0]["id"]
        self.post(self.c, f"/sharing/approve/{request_id}", file_id=str(signed_id), file_password=FPW)
        shared = self.rows("SELECT * FROM shared_files")[0]
        self.assertIn("verify-shared", bob.get("/sharing").get_data(as_text=True))
        url = f"/signature/verify-shared/{shared['id']}"
        page = self.post(bob, url, encrypted_key=shared["sharing_key_enc"]).get_data(as_text=True)
        self.assertIn("Ditandatangani oleh pemilik dokumen.", page)
        self.assertEqual(self.post(bob, url, encrypted_key="AAAA").status_code, 302)
        self.assertEqual(self.post(self.c, url, encrypted_key=shared["sharing_key_enc"]).status_code, 404)


if __name__ == "__main__":
    unittest.main()
