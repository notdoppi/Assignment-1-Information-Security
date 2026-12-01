"""Assignment 3 - digital signatures for PDF documents.

Libraries are used only for what the assignment allows: key-pair generation,
hashing, encryption and reading/writing PDF objects. The signing and
verification logic (RSA PKCS#1 v1.5, CMS container, PDF ByteRange handling)
lives in this package.
"""
from .pdf_signer import SigningError, sign_pdf
from .pdf_verifier import verify_pdf
