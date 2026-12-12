# PQC Authenticated Key Exchange (AKE)

Proyek UAS Kriptografi — Implementasi ulang protokol sesi aman pasca-kuantum menggunakan **ML-KEM-1024 (Kyber)**, **ML-DSA-65 (Dilithium)**, **HKDF-SHA3-256**, dan **AES-256-GCM**.

## Rujukan Utama
- **Judul:** *Design and implementation of an authenticated post-quantum session protocol using ML-KEM (Kyber), ML-DSA (Dilithium), and AES-256-GCM*
- **Pengarang:** Akinlemi Olushola, S. P. Meenakshi
- **Jurnal:** *Frontiers in Physics*, vol. 13, artikel 1723966 (2026)
- **DOI:** `10.3389/fphy.2025.1723966`

## Struktur Berkas
- `protokol_pqc.py` — Modul bersama: pembingkaian paket TCP, HKDF-SHA3-256, AES-256-GCM (nonce XOR + counter anti-replay), dan pengelolaan kunci identitas ML-DSA-65 server.
- `server.py` — Server socket: membuat kunci sementara ML-KEM-1024, menandatangani transkrip dengan ML-DSA-65, decapsulation, lalu membalas pesan terenkripsi.
- `klien.py` — Klien socket: memverifikasi tanda tangan server, encapsulation ML-KEM-1024, menurunkan kunci sesi, lalu mengirim pesan terenkripsi.
- `test_kripto.py` — Skrip uji coba ringkas seluruh tahap kriptografi dalam satu file.
- `requirements.txt` — Daftar dependensi Python beserta versinya.

## Cara Instalasi
```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Cara Menjalankan Demo (2 Terminal di 1 Laptop)
1. **Terminal 1 (Server):**
   ```powershell
   .\venv\Scripts\python.exe server.py
   ```
   *(Server akan otomatis membuat kunci identitas `server_dsa_pk.key` dan `server_dsa_sk.key` jika belum ada.)*

2. **Terminal 2 (Klien):**
   ```powershell
   .\venv\Scripts\python.exe klien.py
   ```
   Ketik pesan setelah handshake berhasil, atau ketik `keluar` untuk menutup sesi.

   Untuk uji cepat satu pesan tanpa mode interaktif:
   ```powershell
   .\venv\Scripts\python.exe klien.py --message "Halo PQC"
   ```
