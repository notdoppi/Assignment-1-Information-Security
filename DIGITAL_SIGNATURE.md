# Assignment 3: Digital Signature PDF

## Cara menjalankan

```bash
pip install -r requirements.txt          # tambahan baru: pypdf
```

```bash
copy .env.example .env
```

```bash
python app.py                            # http://127.0.0.1:5000
```

## Skenario demo

1. Login, unggah PDF di kategori *Medical Documents*.
2. Klik **Sign**. Isi password enkripsi berkas dan passphrase tanda tangan.
   Jika belum punya key pair, aplikasi membuatnya otomatis.
3. Unduh `..._signed.pdf`, lalu verifikasi di menu **Signature** (hasil: VALID).
4. Ubah satu byte atau tambahkan teks di akhir berkas, verifikasi lagi (TIDAK VALID / DIUBAH).
5. Bagikan PDF bertanda tangan lewat **Sharing** (Assignment 2). Penerima klik **Verify signature**.

## Alur tanda tangan

```text
PDF asli
  + incremental update: field tanda tangan, /ByteRange, /Contents <000...> (placeholder)
  -> data = seluruh berkas KECUALI string hex /Contents
  -> signedAttrs = { contentType, messageDigest = SHA-256(data), signingTime, signingCertificateV2 }
  -> signature = RSA_private( PKCS#1 v1.5 padding( SHA-256(signedAttrs) ) )
  -> CMS SignedData (signedAttrs + signature + sertifikat) ditulis ke /Contents
```

Verifikasi: periksa `/ByteRange`, hitung ulang hash, bandingkan dengan `messageDigest`, hitung
`signature^e mod n` dan bandingkan dengan blok padding yang diharapkan, lalu cocokkan sertifikat
dengan database.

## Apa yang memakai library dan apa yang dibuat sendiri

| Bagian | Implementasi |
|---|---|
| Pembangkitan key pair, sertifikat X.509 | `cryptography` |
| Hash SHA-256 | `hashlib` |
| Enkripsi private key (AES-GCM + PBKDF2) | `cryptography`, lewat `vault_crypto` Assignment 1 |
| Membaca dan menyusun objek PDF | `pypdf` |
| Padding PKCS#1 v1.5, operasi RSA, verifikasi | sendiri: `rsa_pkcs1.py` |
| Encoder/decoder DER dan CMS | sendiri: `asn1.py`, `cms.py` |
| Incremental update, xref, ByteRange, verifikasi PDF | sendiri: `pdf_signer.py`, `pdf_verifier.py` |

Sertifikat dibuat dan ditandatangani oleh library sebagai bagian dari pembangkitan identitas kunci.
Tanda tangan **dokumen** tidak memakai fungsi sign/verify milik library mana pun.

## Keputusan desain dan alasannya

| Keputusan | Alasan | Konsekuensi |
|---|---|---|
| RSA-2048, e=65537 | Didukung semua PDF reader, konsisten dengan Assignment 2 | Untuk masa pakai jangka panjang, RSA-3072 lebih disarankan |
| SHA-256 | Tahan collision; MD5 dan SHA-1 sudah patah (birthday attack) | - |
| PKCS#1 v1.5, bukan PSS | Kompatibilitas terluas; deterministik sehingga bisa diuji byte demi byte terhadap library acuan | PSS punya bukti keamanan lebih kuat |
| Bandingkan seluruh blok padding | Mencegah pemalsuan ala Bleichenbacher akibat parsing padding yang longgar | - |
| Blinding, CRT, cek ulang hasil | Menyamarkan timing; CRT mempercepat; cek ulang mencegah kebocoran faktor prima akibat fault | Python tidak constant-time sepenuhnya |
| Key tanda tangan terpisah dari key sharing | Satu key satu fungsi (NIST SP 800-57); mengganti satu tidak merusak yang lain | Tiap user punya dua key pair |
| Private key dienkripsi passphrase pemilik | Database yang bocor atau admin tidak bisa langsung menandatangani atas nama user, mendukung non-repudiation | Lupa passphrase berarti harus membuat key baru |
| Key lama: private key dihapus, sertifikat disimpan | Tanda tangan lama tetap bisa dikenali | Belum ada pencabutan (revocation) |
| Sertifikat self-signed per user, `CA:FALSE` | Tidak perlu CA; mempercayai satu user tidak berarti mempercayai sertifikat lain buatannya | Reader pihak ketiga perlu diberi trust manual |
| Nama di sertifikat hanya username | Nama lengkap, email, tanggal lahir adalah data pribadi (UU PDP); PDF bisa beredar | Identitas legal tidak dibuktikan |
| `adbe.pkcs7.detached` + CMS | Format standar PDF yang dikenali reader pihak ketiga | - |
| Incremental update | Byte asli tidak berubah | Ukuran bertambah sekitar 17 KB |
| `/Contents` 8192 byte | Cukup untuk CMS RSA-2048 beserta sertifikat | Sisa diisi nol |
| Tanda tangan tidak terlihat (invisible) | Tidak menutupi isi dokumen medis | Dilihat lewat panel signature di reader |
| Satu tanda tangan per dokumen | Soal meminta tanda tangan pemilik; memilah perubahan sah di antara banyak tanda tangan rawan celah | Tidak mendukung multi-signer |
| Perubahan apa pun setelah tanda tangan = DIUBAH | Menangkal serangan incremental update | Anotasi yang sah juga ditandai berubah |
| Identitas diambil dari database, bukan dari nama di PDF | Siapa pun bisa membuat sertifikat bernama "alice" | PDF dari luar berstatus "penanda tangan tidak dikenal" |
| Hasil sign diverifikasi sebelum disimpan | Mencegah menyimpan PDF yang tanda tangannya rusak | - |
| Hasil disimpan sebagai berkas baru, terenkripsi | Berkas asli tetap ada; data at rest tetap terenkripsi seperti Assignment 1 | Ruang penyimpanan bertambah |

## Verifikasi oleh pihak ketiga (bonus)

Sudah diuji:

```bash
pdfsig dokumen_signed.pdf     # Poppler: "Signature is Valid", "Total document signed"
```

CMS yang diekstrak juga lolos `openssl cms -verify`.

Karena sertifikatnya self-signed, reader akan menyatakan identitas penanda tangan belum dipercaya
sampai sertifikatnya ditambahkan. Di Adobe Acrobat Reader: buka panel **Signatures**, klik kanan
tanda tangan, **Show Signature Properties**, **Show Signer's Certificate**, tab **Trust**,
**Add to Trusted Certificates**. Cocokkan dulu fingerprint dengan yang tampil di menu Signature.
**Langkah Adobe ini belum diuji**, jadi coba sebelum demo.

Catatan: `pdfsig` 24.02 tetap menampilkan "Unknown issue" untuk status sertifikat non-CA meskipun
sudah dipercaya. Status itu terpisah dari validitas tanda tangan.

## Keterbatasan

- Penandatanganan terjadi di server, sehingga server melihat passphrase dan private key sesaat.
- Waktu tanda tangan berasal dari jam server, tanpa Timestamp Authority.
- Tidak ada revocation (CRL/OCSP) dan tidak ada validasi jangka panjang (LTV).
- PDF yang diproteksi password internal atau sudah bertanda tangan ditolak saat signing.
- Verifier hanya mendukung RSA PKCS#1 v1.5 dengan SHA-2 dan signed attributes.

## Pengujian

```bash
# Linux/macOS
SECRET_KEY=test-only python -m unittest tests.test_signature -v
# PowerShell
$env:SECRET_KEY="test-only"; python -m unittest tests.test_signature -v
```
