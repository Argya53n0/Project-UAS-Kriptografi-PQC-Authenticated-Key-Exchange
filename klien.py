"""Program Klien untuk protokol PQC Authenticated Key Exchange (AKE)."""

import argparse
import os
import socket
from pathlib import Path
from dilithium_py.ml_dsa import ML_DSA_65
from kyber_py.ml_kem import ML_KEM_1024
from protokol_pqc import (
    CYAN,
    DEFAULT_HOST,
    DEFAULT_PORT,
    DIM,
    GREEN,
    RED,
    RESET,
    SERVER_PK_FILE,
    aktifkan_terminal_visual,
    cetak_banner,
    cetak_kunci_sesi,
    cetak_proses_dekripsi,
    cetak_proses_enkripsi,
    dekripsi_record,
    enkripsi_record,
    hitung_hash_transkrip,
    kirim_paket,
    terima_paket,
    turunkan_kunci_sesi,
)


def jalankan_klien(host: str, port: int, dsa_pk: bytes, pesan_otomatis: str | None) -> None:
    """Hubungkan ke server, verifikasi ML-DSA-65, lakukan ML-KEM-1024, lalu kirim pesan."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.connect((host, port))
        print(f"{CYAN}[Klien]{RESET} Terhubung ke {host}:{port}")

        # 1. Kirim client_nonce
        client_nonce = os.urandom(16)
        kirim_paket(sock, client_nonce)
        print(f"{DIM}[1/4]{RESET} Mengirim nonce klien ({len(client_nonce)} byte).")

        # 2. Terima kunci publik sementara ML-KEM-1024 dan tanda tangan server
        kem_pk = terima_paket(sock)
        signature = terima_paket(sock)

        # 3. Verifikasi tanda tangan server (wajib valid)
        transcript = client_nonce + kem_pk
        if not ML_DSA_65.verify(dsa_pk, transcript, signature):
            print(f"{RED}✗ PERINGATAN: Tanda tangan server TIDAK VALID! Handshake dibatalkan.{RESET}")
            return
        print(f"{GREEN}[2/4] ✓ Tanda tangan ML-DSA-65 server VALID.{RESET}")

        # 4. Encapsulate untuk menghasilkan shared secret + ciphertext
        shared_secret, ct = ML_KEM_1024.encaps(kem_pk)
        kirim_paket(sock, ct)
        print(f"{DIM}[3/4]{RESET} Encapsulate ML-KEM-1024 & kirim ciphertext ({len(ct)} byte).")

        # 5. Turunkan kunci sesi via HKDF-SHA3-256
        transcript_hash = hitung_hash_transkrip(client_nonce, kem_pk, ct)
        kunci = turunkan_kunci_sesi(shared_secret, transcript_hash)
        print(f"{GREEN}[4/4] ✓ Handshake selesai! Kunci sesi AES-256-GCM siap.{RESET}")
        cetak_kunci_sesi("Klien", shared_secret, kunci)

        counter_c2s = 1
        counter_s2c = 1

        if pesan_otomatis is not None:
            pesan_bytes = pesan_otomatis.encode("utf-8")
            record = enkripsi_record(
                kunci["key_c2s"], kunci["iv_c2s"], counter_c2s, pesan_bytes
            )
            cetak_proses_enkripsi("Klien", counter_c2s, kunci["iv_c2s"], pesan_bytes, record)
            counter_c2s += 1
            kirim_paket(sock, record)

            record_masuk = terima_paket(sock)
            balasan = dekripsi_record(
                kunci["key_s2c"], kunci["iv_s2c"], counter_s2c, record_masuk
            )
            cetak_proses_dekripsi("Klien", counter_s2c, kunci["iv_s2c"], record_masuk, balasan)
            return

        print("\nKetik pesan terenkripsi (ketik 'keluar' untuk mengakhiri):")
        while True:
            pesan = input("Klien > ").strip()
            if not pesan:
                continue
            pesan_bytes = pesan.encode("utf-8")
            record = enkripsi_record(
                kunci["key_c2s"], kunci["iv_c2s"], counter_c2s, pesan_bytes
            )
            cetak_proses_enkripsi("Klien", counter_c2s, kunci["iv_c2s"], pesan_bytes, record)
            counter_c2s += 1
            kirim_paket(sock, record)

            record_masuk = terima_paket(sock)
            balasan = dekripsi_record(
                kunci["key_s2c"], kunci["iv_s2c"], counter_s2c, record_masuk
            )
            cetak_proses_dekripsi("Klien", counter_s2c, kunci["iv_s2c"], record_masuk, balasan)
            counter_s2c += 1

            if pesan.lower() == "keluar":
                break


def main() -> None:
    aktifkan_terminal_visual()
    parser = argparse.ArgumentParser(description="Klien PQC AKE")
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--pubkey", default=str(SERVER_PK_FILE))
    parser.add_argument("--message", default=None, help="Kirim satu pesan lalu keluar.")
    args = parser.parse_args()

    cetak_banner("KLIEN · PQC Authenticated Key Exchange", "ML-KEM-1024 + ML-DSA-65 + HKDF-SHA3-256 + AES-256-GCM")

    pk_path = Path(args.pubkey)
    if not pk_path.exists():
        raise FileNotFoundError(
            f"File kunci publik server '{pk_path}' tidak ditemukan. Jalankan server.py terlebih dahulu."
        )

    dsa_pk = pk_path.read_bytes()
    jalankan_klien(args.host, args.port, dsa_pk, args.message)


if __name__ == "__main__":
    main()
