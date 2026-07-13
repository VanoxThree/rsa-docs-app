# =============================================================================
# app.py — RSA DocuCrypt
# -----------------------------------------------------------------------------
# Aplikasi Enkripsi & Dekripsi Isi Dokumen Word Menggunakan Algoritma RSA
# Tugas Mata Kuliah: Keamanan Data
#
# Catatan penting:
# - Algoritma keamanan: RSA 2048-bit + padding OAEP (SHA-256).
# - Yang dienkripsi: HANYA isi teks paragraf di dalam .docx.
# - File HASIL ENKRIPSI sengaja disimpan sebagai plain-text berekstensi .docx,
#   sehingga Microsoft Word TIDAK bisa membukanya (bukan format OOXML valid).
#   Untuk melihat isi ciphertext-nya, user harus pakai teks editor seperti
#   Notepad, VS Code, Sublime Text, dll.
# - File ASLI (.docx) dan file HASIL DEKRIPSI tetap .docx valid yang bisa
#   dibuka normal di Microsoft Word.
# - Base64 hanya dipakai sebagai pembungkus (agar bytes biner bisa ditulis
#   sebagai teks), bukan sebagai algoritma keamanan.
# =============================================================================

import os
import io
import base64
import uuid

from flask import (
    Flask, render_template, request, redirect,
    url_for, send_file, flash
)
from werkzeug.utils import secure_filename

from docx import Document

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding


# =============================================================================
# KONFIGURASI APLIKASI
# =============================================================================
app = Flask(__name__)
app.secret_key = "ganti-secret-key-ini-untuk-produksi"

BASE_DIR      = os.path.dirname(os.path.abspath(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
OUTPUT_FOLDER = os.path.join(BASE_DIR, "outputs")
KEY_FOLDER    = os.path.join(BASE_DIR, "keys")

for folder in (UPLOAD_FOLDER, OUTPUT_FOLDER, KEY_FOLDER):
    os.makedirs(folder, exist_ok=True)

ALLOWED_EXTENSION = ".docx"
RSA_KEY_SIZE      = 2048
HASH_ALGORITHM    = hashes.SHA256()

# Header/footer yang ditulis di file hasil enkripsi.
# Berguna sebagai penanda agar user tahu ini bukan .docx biasa,
# dan agar proses dekripsi bisa mengenali format file ini.
ENCRYPT_HEADER = "===== RSA DOCUCRYPT ENCRYPTED FILE =====\n"
ENCRYPT_FOOTER = "\n===== END OF ENCRYPTED FILE ====="


# =============================================================================
# HELPER FUNCTIONS
# =============================================================================

def is_valid_docx(filename: str) -> bool:
    """Validasi ekstensi file: harus .docx."""
    return bool(filename) and filename.lower().endswith(ALLOWED_EXTENSION)


def read_docx_text(filepath: str) -> str:
    """
    Membaca seluruh teks dari file .docx yang valid (file asli).
    Setiap paragraf dipisah dengan newline agar struktur bisa dipulihkan.
    """
    document = Document(filepath)
    return "\n".join(p.text for p in document.paragraphs)


def write_encrypted_file(encrypted_lines: list, output_path: str) -> None:
    """
    Menyimpan hasil enkripsi sebagai PLAIN TEXT berekstensi .docx.
    File ini BUKAN .docx valid sehingga Microsoft Word tidak bisa membukanya.
    User harus menggunakan teks editor (Notepad, VS Code, dll) untuk melihat isinya.

    Format isi file:
        ===== RSA DOCUCRYPT ENCRYPTED FILE =====
        <blok ciphertext Base64 baris 1>
        <blok ciphertext Base64 baris 2>
        ...
        ===== END OF ENCRYPTED FILE =====
    """
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(ENCRYPT_HEADER)
        for line in encrypted_lines:
            f.write(line + "\n")
        f.write(ENCRYPT_FOOTER)


def read_encrypted_file(filepath: str) -> list:
    """
    Membaca file hasil enkripsi (plain text berekstensi .docx).
    Mengabaikan baris header, footer, dan baris kosong.
    Mengembalikan list string — setiap elemen = 1 blok ciphertext Base64.
    """
    with open(filepath, "r", encoding="utf-8") as f:
        lines = f.readlines()

    encrypted_lines = []
    for line in lines:
        stripped = line.strip()
        # Abaikan baris header, footer, dan baris kosong
        if stripped == "" or stripped.startswith("====="):
            continue
        encrypted_lines.append(stripped)

    return encrypted_lines


def write_docx_result(paragraphs: list, output_path: str) -> None:
    """
    Menyimpan teks hasil dekripsi ke file .docx VALID yang bisa dibuka Word.
    """
    document = Document()
    for para in paragraphs:
        document.add_paragraph(para)
    document.save(output_path)


def get_max_chunk_size(public_key) -> int:
    """
    Hitung ukuran maksimum plaintext (byte) yang aman dienkripsi RSA+OAEP:
        max_chunk = (key_size_bytes) - 2*(hash_size) - 2
    Untuk 2048-bit + SHA-256: 256 - 64 - 2 = 190 byte.
    """
    key_size_bytes = public_key.key_size // 8
    hash_size = HASH_ALGORITHM.digest_size
    return key_size_bytes - (2 * hash_size) - 2


def split_into_chunks(text: str, chunk_size: int) -> list:
    """Pecah teks menjadi beberapa chunk bytes berukuran max chunk_size."""
    data_bytes = text.encode("utf-8")
    chunks = [data_bytes[i:i + chunk_size] for i in range(0, len(data_bytes), chunk_size)]
    return chunks if chunks else [b""]


def oaep_padding():
    """Konfigurasi padding OAEP yang dipakai enkripsi & dekripsi."""
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=HASH_ALGORITHM),
        algorithm=HASH_ALGORITHM,
        label=None,
    )


def encrypt_text_with_rsa(plain_text: str, public_key) -> list:
    """
    Enkripsi teks dengan RSA+OAEP.
    Return: list of Base64 string (1 elemen = 1 blok ciphertext).
    """
    chunk_size = get_max_chunk_size(public_key)
    chunks = split_into_chunks(plain_text, chunk_size)
    encrypted_lines = []
    for chunk in chunks:
        cipher_bytes = public_key.encrypt(chunk, oaep_padding())
        encrypted_lines.append(base64.b64encode(cipher_bytes).decode("ascii"))
    return encrypted_lines


def decrypt_lines_with_rsa(encrypted_lines: list, private_key) -> str:
    """
    Dekripsi list blok ciphertext (Base64) kembali menjadi teks asli.
    """
    plain_chunks = []
    for line in encrypted_lines:
        if not line.strip():
            continue
        try:
            cipher_bytes  = base64.b64decode(line)
            plain_bytes   = private_key.decrypt(cipher_bytes, oaep_padding())
            plain_chunks.append(plain_bytes)
        except Exception as exc:
            raise ValueError(
                "Gagal mendekripsi salah satu blok teks. "
                "Pastikan Private Key benar dan file hasil enkripsi tidak rusak."
            ) from exc
    return b"".join(plain_chunks).decode("utf-8")


# =============================================================================
# ROUTES
# =============================================================================

@app.route("/")
def home():
    return render_template("index.html")


# ---- Generate Key ----
@app.route("/generate", methods=["GET", "POST"])
def generate_key():
    if request.method == "POST":
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=RSA_KEY_SIZE)
        public_key  = private_key.public_key()

        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        public_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

        token = uuid.uuid4().hex[:10]
        public_filename  = f"public_key_{token}.pem"
        private_filename = f"private_key_{token}.pem"

        with open(os.path.join(KEY_FOLDER, public_filename), "wb") as f:
            f.write(public_pem)
        with open(os.path.join(KEY_FOLDER, private_filename), "wb") as f:
            f.write(private_pem)

        return render_template(
            "generate_key.html",
            generated=True,
            public_key_text=public_pem.decode("utf-8"),
            private_key_text=private_pem.decode("utf-8"),
            public_filename=public_filename,
            private_filename=private_filename,
            key_size=RSA_KEY_SIZE,
        )
    return render_template("generate_key.html", generated=False)


@app.route("/download-key/<filename>")
def download_key(filename):
    safe_name = secure_filename(filename)
    filepath  = os.path.join(KEY_FOLDER, safe_name)
    if not os.path.exists(filepath):
        flash("File key tidak ditemukan. Silakan generate ulang.", "error")
        return redirect(url_for("generate_key"))
    return send_file(filepath, as_attachment=True, download_name=safe_name)


# ---- Enkripsi ----
@app.route("/encrypt", methods=["GET", "POST"])
def encrypt_page():
    if request.method == "POST":
        docx_file = request.files.get("docx_file")
        key_file  = request.files.get("public_key_file")

        if not docx_file or docx_file.filename == "":
            flash("Silakan pilih file Word (.docx) yang ingin dienkripsi.", "error")
            return redirect(url_for("encrypt_page"))
        if not is_valid_docx(docx_file.filename):
            flash("Format file tidak didukung. Harap upload file berformat .docx saja.", "error")
            return redirect(url_for("encrypt_page"))
        if not key_file or key_file.filename == "":
            flash("Silakan upload file Public Key (.pem).", "error")
            return redirect(url_for("encrypt_page"))

        # Simpan file docx yang diupload
        original_filename = secure_filename(docx_file.filename)
        upload_path = os.path.join(UPLOAD_FOLDER, original_filename)
        docx_file.save(upload_path)

        # Pastikan file yang diupload memang .docx valid (bisa dibaca python-docx)
        try:
            original_text = read_docx_text(upload_path)
        except Exception:
            flash("File Word tidak dapat dibaca. Pastikan file tidak rusak dan benar-benar format .docx.", "error")
            return redirect(url_for("encrypt_page"))

        if original_text.strip() == "":
            flash("File Word kosong. Tidak ada teks yang bisa dienkripsi.", "error")
            return redirect(url_for("encrypt_page"))

        # Baca public key
        try:
            public_key = serialization.load_pem_public_key(key_file.read())
        except Exception:
            flash("Public Key tidak valid. Pastikan file .pem benar dan tidak rusak.", "error")
            return redirect(url_for("encrypt_page"))

        # Proses enkripsi RSA
        try:
            encrypted_lines = encrypt_text_with_rsa(original_text, public_key)
        except Exception as exc:
            flash(f"Terjadi kesalahan saat proses enkripsi: {exc}", "error")
            return redirect(url_for("encrypt_page"))

        # -------------------------------------------------------------
        # SIMPAN HASIL ENKRIPSI SEBAGAI PLAIN TEXT BEREKSTENSI .docx
        # File ini TIDAK valid sebagai .docx sehingga Word tidak bisa
        # membukanya. Harus dibuka dengan teks editor.
        # -------------------------------------------------------------
        output_filename = f"encrypted_{original_filename}"
        output_path     = os.path.join(OUTPUT_FOLDER, output_filename)
        write_encrypted_file(encrypted_lines, output_path)

        return render_template(
            "encrypt.html",
            success=True,
            download_filename=output_filename,
            total_chunks=len(encrypted_lines),
        )

    return render_template("encrypt.html", success=False)


# ---- Dekripsi ----
@app.route("/decrypt", methods=["GET", "POST"])
def decrypt_page():
    if request.method == "POST":
        docx_file = request.files.get("docx_file")
        key_file  = request.files.get("private_key_file")

        if not docx_file or docx_file.filename == "":
            flash("Silakan pilih file Word hasil enkripsi.", "error")
            return redirect(url_for("decrypt_page"))
        if not is_valid_docx(docx_file.filename):
            flash("Format file tidak didukung. Harap upload file berformat .docx saja.", "error")
            return redirect(url_for("decrypt_page"))
        if not key_file or key_file.filename == "":
            flash("Silakan upload file Private Key (.pem).", "error")
            return redirect(url_for("decrypt_page"))

        # Simpan file hasil enkripsi yang diupload
        original_filename = secure_filename(docx_file.filename)
        upload_path = os.path.join(UPLOAD_FOLDER, original_filename)
        docx_file.save(upload_path)

        # Baca private key
        try:
            private_key = serialization.load_pem_private_key(key_file.read(), password=None)
        except Exception:
            flash("Private Key tidak valid. Pastikan file .pem benar dan tidak rusak.", "error")
            return redirect(url_for("decrypt_page"))

        # -------------------------------------------------------------
        # BACA FILE HASIL ENKRIPSI SEBAGAI PLAIN TEXT
        # (bukan sebagai .docx, karena memang bukan file .docx valid)
        # -------------------------------------------------------------
        try:
            encrypted_lines = read_encrypted_file(upload_path)
        except Exception:
            flash(
                "File tidak dapat dibaca. Pastikan ini adalah file hasil enkripsi RSA DocuCrypt "
                "yang benar, bukan file .docx biasa.",
                "error"
            )
            return redirect(url_for("decrypt_page"))

        if not encrypted_lines:
            flash("Tidak ada data ciphertext yang ditemukan dalam file ini.", "error")
            return redirect(url_for("decrypt_page"))

        # Proses dekripsi RSA
        try:
            decrypted_text = decrypt_lines_with_rsa(encrypted_lines, private_key)
        except ValueError as exc:
            flash(str(exc), "error")
            return redirect(url_for("decrypt_page"))
        except Exception as exc:
            flash(f"Terjadi kesalahan saat proses dekripsi: {exc}", "error")
            return redirect(url_for("decrypt_page"))

        # -------------------------------------------------------------
        # SIMPAN HASIL DEKRIPSI SEBAGAI .docx VALID — BISA DIBUKA WORD
        # -------------------------------------------------------------
        original_paragraphs = decrypted_text.split("\n")

        base_name = original_filename
        if base_name.startswith("encrypted_"):
            base_name = base_name[len("encrypted_"):]
        output_filename = f"decrypted_{base_name}"
        output_path     = os.path.join(OUTPUT_FOLDER, output_filename)
        write_docx_result(original_paragraphs, output_path)

        return render_template(
            "decrypt.html",
            success=True,
            download_filename=output_filename,
        )

    return render_template("decrypt.html", success=False)


# ---- Download output ----
@app.route("/download-output/<filename>")
def download_output(filename):
    safe_name = secure_filename(filename)
    filepath  = os.path.join(OUTPUT_FOLDER, safe_name)
    if not os.path.exists(filepath):
        flash("File hasil tidak ditemukan. Silakan ulangi proses.", "error")
        return redirect(url_for("home"))
    return send_file(filepath, as_attachment=True, download_name=safe_name)


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
