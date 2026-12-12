"""Modul bersama untuk protokol PQC Authenticated Key Exchange (AKE).

Berisi primitif kriptografi (HKDF-SHA3-256, AES-256-GCM, XOR nonce)
dan pembingkaian paket TCP agar digunakan konsisten oleh server dan klien.
"""

import hashlib
import os
import socket
import struct
import sys
from pathlib import Path

# Kode warna ANSI untuk tampilan terminal yang rapi
RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
CYAN = "\033[96m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
MAGENTA = "\033[95m"
RED = "\033[91m"
BLUE = "\033[94m"


def aktifkan_terminal_visual() -> None:
    """Aktifkan dukungan UTF-8 dan warna ANSI di terminal Windows."""
    if sys.platform == "win32":
        os.system("")
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8")
        except Exception:
            pass
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from dilithium_py.ml_dsa import ML_DSA_65

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 5050
SERVER_PK_FILE = Path("server_dsa_pk.key")
SERVER_SK_FILE = Path("server_dsa_sk.key")


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    """Baca tepat n byte dari socket, lempar ConnectionError jika terputus."""
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Koneksi ditutup sebelum data selesai diterima.")
        buf.extend(chunk)
    return bytes(buf)


def kirim_paket(sock: socket.socket, data: bytes) -> None:
    """Kirim satu paket byte dengan awalan panjang 4-byte big-endian."""
    header = struct.pack("!I", len(data))
    sock.sendall(header + data)


def terima_paket(sock: socket.socket) -> bytes:
    """Terima satu paket byte yang diawali panjang 4-byte big-endian."""
    (length,) = struct.unpack("!I", _recv_exact(sock, 4))
    if length > 16 * 1024 * 1024:
        raise ValueError(f"Ukuran paket terlalu besar: {length} byte")
    return _recv_exact(sock, length)


def buat_nonce(base_iv: bytes, counter: int) -> bytes:
    """Bangun nonce 12-byte dari IV dasar XOR penghitung record."""
    counter_bytes = counter.to_bytes(len(base_iv), "big")
    return bytes(a ^ b for a, b in zip(base_iv, counter_bytes))


def hitung_hash_transkrip(client_nonce: bytes, kem_pk: bytes, ct: bytes) -> bytes:
    """Hitung hash SHA3-256 dari seluruh transkrip handshake."""
    return hashlib.sha3_256(client_nonce + kem_pk + ct).digest()


def turunkan_kunci_sesi(shared_secret: bytes, transcript_hash: bytes) -> dict:
    """Turunkan kunci sesi dan IV dasar dua arah via HKDF-SHA3-256."""
    okm = HKDF(
        algorithm=hashes.SHA3_256(),
        length=88,
        salt=transcript_hash,
        info=b"pqc-ake-session-keys",
    ).derive(shared_secret)
    return {
        "key_s2c": okm[0:32],
        "iv_s2c": okm[32:44],
        "key_c2s": okm[44:76],
        "iv_c2s": okm[76:88],
    }


def enkripsi_record(key: bytes, base_iv: bytes, counter: int, plaintext: bytes) -> bytes:
    """Enkripsi pesan aplikasi dengan AES-256-GCM dan counter sebagai AAD."""
    nonce = buat_nonce(base_iv, counter)
    aad = struct.pack("!Q", counter)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    return aad + ciphertext


def dekripsi_record(key: bytes, base_iv: bytes, expected_counter: int, record: bytes) -> bytes:
    """Dekripsi record AES-256-GCM sambil memverifikasi nomor urut (anti-replay)."""
    if len(record) < 8:
        raise ValueError("Record tidak valid (terlalu pendek).")
    aad = record[:8]
    (counter,) = struct.unpack("!Q", aad)
    if counter != expected_counter:
        raise ValueError(
            f"Nomor urut record tidak cocok (diharapkan {expected_counter}, diterima {counter})."
        )
    nonce = buat_nonce(base_iv, counter)
    return AESGCM(key).decrypt(nonce, record[8:], aad)


def ringkas_hex(data: bytes, max_bytes: int = 16) -> str:
    """Format potongan byte menjadi string hex ringkas untuk tampilan terminal."""
    if len(data) <= max_bytes:
        return data.hex()
    return f"{data[:max_bytes].hex()}... ({len(data)} byte)"


def cetak_banner(judul: str, subjudul: str) -> None:
    """Tampilkan header panel sederhana di awal program."""
    lebar = max(len(judul), len(subjudul)) + 4
    print(f"\n{CYAN}╭{'─' * lebar}╮{RESET}")
    print(f"{CYAN}│{RESET}  {BOLD}{judul.ljust(lebar - 4)}{RESET}  {CYAN}│{RESET}")
    print(f"{CYAN}│{RESET}  {DIM}{subjudul.ljust(lebar - 4)}{RESET}  {CYAN}│{RESET}")
    print(f"{CYAN}╰{'─' * lebar}╯{RESET}\n")


def cetak_kunci_sesi(peran: str, shared_secret: bytes, kunci: dict) -> None:
    """Tampilkan ringkasan kunci hasil handshake dalam kotak rapi."""
    print(f"{MAGENTA}╭─ [{peran}] Ringkasan Kunci Sesi (HKDF-SHA3-256) ──────────────╮{RESET}")
    print(f"{MAGENTA}│{RESET}  Shared Secret : {BOLD}{ringkas_hex(shared_secret)}{RESET}")
    print(f"{MAGENTA}│{RESET}  Kunci C -> S  : {ringkas_hex(kunci['key_c2s'])}")
    print(f"{MAGENTA}│{RESET}  Kunci S -> C  : {ringkas_hex(kunci['key_s2c'])}")
    print(f"{MAGENTA}╰──────────────────────────────────────────────────────────────╯{RESET}")


def cetak_proses_enkripsi(
    peran: str, counter: int, base_iv: bytes, plaintext: bytes, record: bytes
) -> None:
    """Tampilkan visual proses enkripsi AES-256-GCM di terminal."""
    nonce = buat_nonce(base_iv, counter)
    ciphertext = record[8:]
    teks = plaintext.decode("utf-8", errors="replace")
    print(f"\n{CYAN}╭─ [{peran}] ENKRIPSI AES-256-GCM · Record #{counter} ───────────────────╮{RESET}")
    print(f"{CYAN}│{RESET}  Plaintext  : {GREEN}{BOLD}{teks}{RESET}")
    print(f"{CYAN}│{RESET}  Nonce (IV) : {YELLOW}{nonce.hex()}{RESET} {DIM}(12 byte){RESET}")
    print(f"{CYAN}│{RESET}  Ciphertext : {YELLOW}{ringkas_hex(ciphertext)}{RESET}")
    print(f"{CYAN}╰──────────────────────────────────────────────────────────────╯{RESET}")


def cetak_proses_dekripsi(
    peran: str, counter: int, base_iv: bytes, record: bytes, plaintext: bytes
) -> None:
    """Tampilkan visual proses dekripsi AES-256-GCM di terminal."""
    nonce = buat_nonce(base_iv, counter)
    ciphertext = record[8:]
    teks = plaintext.decode("utf-8", errors="replace")
    print(f"\n{BLUE}╭─ [{peran}] DEKRIPSI AES-256-GCM · Record #{counter} ───────────────────╮{RESET}")
    print(f"{BLUE}│{RESET}  Ciphertext : {YELLOW}{ringkas_hex(ciphertext)}{RESET}")
    print(f"{BLUE}│{RESET}  Nonce (IV) : {YELLOW}{nonce.hex()}{RESET} {DIM}(12 byte){RESET}")
    print(f"{BLUE}│{RESET}  Plaintext  : {GREEN}{BOLD}{teks}{RESET}")
    print(f"{BLUE}╰──────────────────────────────────────────────────────────────╯{RESET}")


def muat_atau_buat_identitas_server(
    pk_path: Path = SERVER_PK_FILE, sk_path: Path = SERVER_SK_FILE
) -> tuple[bytes, bytes]:
    """Muat pasangan kunci ML-DSA-65 server, atau buat baru jika belum ada."""
    if pk_path.exists() and sk_path.exists():
        return pk_path.read_bytes(), sk_path.read_bytes()
    pk, sk = ML_DSA_65.keygen()
    pk_path.write_bytes(pk)
    sk_path.write_bytes(sk)
    return pk, sk
