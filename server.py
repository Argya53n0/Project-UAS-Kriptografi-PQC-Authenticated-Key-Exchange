"""Program Server untuk protokol PQC Authenticated Key Exchange (AKE)."""

import argparse
import socket
from dilithium_py.ml_dsa import ML_DSA_65
from kyber_py.ml_kem import ML_KEM_1024
from protokol_pqc import (
    DEFAULT_HOST,
    DEFAULT_PORT,
    cetak_proses_dekripsi,
    cetak_proses_enkripsi,
    dekripsi_record,
    enkripsi_record,
    hitung_hash_transkrip,
    kirim_paket,
    muat_atau_buat_identitas_server,
    ringkas_hex,
    terima_paket,
    turunkan_kunci_sesi,
)


def tangani_klien(conn: socket.socket, addr: tuple[str, int], dsa_sk: bytes) -> None:
    """Jalankan handshake PQC AKE dan sesi pesan terenkripsi untuk satu klien."""
    print(f"\n[Server] Klien terhubung dari {addr[0]}:{addr[1]}")
    try:
        # 1. Terima client_nonce
        client_nonce = terima_paket(conn)

        # 2. Buat kunci sementara ML-KEM-1024 dan tandatangani transkrip
        kem_pk, kem_sk = ML_KEM_1024.keygen()
        transcript = client_nonce + kem_pk
        signature = ML_DSA_65.sign(dsa_sk, transcript)

        kirim_paket(conn, kem_pk)
        kirim_paket(conn, signature)
        print("[Server] Mengirim kunci publik ML-KEM-1024 + tanda tangan ML-DSA-65.")

        # 3. Terima ciphertext ML-KEM-1024 dari klien
        ct = terima_paket(conn)

        # 4. Decapsulate untuk memperoleh shared secret, lalu buang kem_sk (forward secrecy)
        shared_secret = ML_KEM_1024.decaps(kem_sk, ct)
        del kem_sk

        # 5. Turunkan kunci sesi via HKDF-SHA3-256
        transcript_hash = hitung_hash_transkrip(client_nonce, kem_pk, ct)
        kunci = turunkan_kunci_sesi(shared_secret, transcript_hash)
        print("[Server] Handshake berhasil! Kunci sesi AES-256-GCM siap.")
        print(f"[Server]   Shared Secret : {ringkas_hex(shared_secret)}")
        print(f"[Server]   Kunci C->S    : {ringkas_hex(kunci['key_c2s'])}")
        print(f"[Server]   Kunci S->C    : {ringkas_hex(kunci['key_s2c'])}")

        # 6. Pertukaran pesan terenkripsi
        counter_c2s = 1
        counter_s2c = 1
        while True:
            try:
                record_masuk = terima_paket(conn)
            except ConnectionError:
                print("[Server] Klien menutup koneksi.")
                break

            plaintext = dekripsi_record(
                kunci["key_c2s"], kunci["iv_c2s"], counter_c2s, record_masuk
            )
            cetak_proses_dekripsi("Server", counter_c2s, kunci["iv_c2s"], record_masuk, plaintext)
            counter_c2s += 1
            pesan = plaintext.decode("utf-8")

            if pesan.lower() == "keluar":
                balasan = "Sesi ditutup oleh server."
                balasan_bytes = balasan.encode("utf-8")
                record_keluar = enkripsi_record(
                    kunci["key_s2c"], kunci["iv_s2c"], counter_s2c, balasan_bytes
                )
                cetak_proses_enkripsi("Server", counter_s2c, kunci["iv_s2c"], balasan_bytes, record_keluar)
                kirim_paket(conn, record_keluar)
                break

            balasan = f"Server menerima: '{pesan}'"
            balasan_bytes = balasan.encode("utf-8")
            record_keluar = enkripsi_record(
                kunci["key_s2c"], kunci["iv_s2c"], counter_s2c, balasan_bytes
            )
            cetak_proses_enkripsi("Server", counter_s2c, kunci["iv_s2c"], balasan_bytes, record_keluar)
            counter_s2c += 1
            kirim_paket(conn, record_keluar)
    except Exception as exc:
        print(f"[Server] Sesi dihentikan: {exc}")
    finally:
        conn.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Server PQC AKE")
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--once", action="store_true", help="Tangani 1 klien lalu berhenti.")
    args = parser.parse_args()

    dsa_pk, dsa_sk = muat_atau_buat_identitas_server()
    print(f"[Server] Identitas ML-DSA-65 siap (pubkey {len(dsa_pk)} byte).")

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((args.host, args.port))
        srv.listen(5)
        print(f"[Server] Menunggu koneksi di {args.host}:{args.port} ...")

        while True:
            conn, addr = srv.accept()
            tangani_klien(conn, addr, dsa_sk)
            if args.once:
                break


if __name__ == "__main__":
    main()
