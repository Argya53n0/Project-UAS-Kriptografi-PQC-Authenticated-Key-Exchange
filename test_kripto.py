"""Uji coba mini protokol PQC AKE dalam satu skrip untuk memverifikasi seluruh komponen."""

import hashlib
import os
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from dilithium_py.ml_dsa import ML_DSA_65
from kyber_py.ml_kem import ML_KEM_1024


def xor_nonce(base_iv: bytes, counter: int) -> bytes:
    """Bangun nonce 12-byte dari IV dasar XOR penghitung record."""
    counter_bytes = counter.to_bytes(len(base_iv), "big")
    return bytes(a ^ b for a, b in zip(base_iv, counter_bytes))


def derive_session_keys(shared_secret: bytes, transcript_hash: bytes) -> dict:
    """Turunkan kunci dan IV dasar untuk kedua arah menggunakan HKDF-SHA3-256."""
    # Output 88 byte: 32 key_s2c + 12 iv_s2c + 32 key_c2s + 12 iv_c2s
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


def main() -> None:
    print("1. Generate kunci identitas server (ML-DSA-65)...")
    dsa_pk, dsa_sk = ML_DSA_65.keygen()
    print(f"   Ukuran pubkey ML-DSA-65 : {len(dsa_pk)} byte")

    print("2. Generate kunci sementara server (ML-KEM-1024) & tandatangani...")
    kem_pk, kem_sk = ML_KEM_1024.keygen()
    client_nonce = os.urandom(16)
    transcript = client_nonce + kem_pk
    signature = ML_DSA_65.sign(dsa_sk, transcript)
    print(f"   Ukuran pubkey ML-KEM-1024: {len(kem_pk)} byte")
    print(f"   Ukuran signature         : {len(signature)} byte")

    print("3. Klien memverifikasi tanda tangan server...")
    valid = ML_DSA_65.verify(dsa_pk, transcript, signature)
    assert valid, "Verifikasi tanda tangan gagal!"
    print("   Tanda tangan VALID!")

    print("4. Klien encapsulate & Server decapsulate...")
    ss_client, ct = ML_KEM_1024.encaps(kem_pk)
    ss_server = ML_KEM_1024.decaps(kem_sk, ct)
    assert ss_client == ss_server, "Shared secret tidak sama!"
    print(f"   Ukuran ciphertext ML-KEM : {len(ct)} byte")
    print("   Shared secret IDENTIK!")

    print("5. HKDF-SHA3-256 turunkan kunci sesi...")
    transcript_hash = hashlib.sha3_256(transcript + ct).digest()
    keys_client = derive_session_keys(ss_client, transcript_hash)
    keys_server = derive_session_keys(ss_server, transcript_hash)
    assert keys_client == keys_server, "Kunci sesi tidak sama!"
    print("   Kunci sesi kedua pihak IDENTIK!")

    print("6. Uji enkripsi & dekripsi AES-256-GCM...")
    plaintext = b"Halo server, ini pesan rahasia pasca-kuantum!"
    nonce_c2s = xor_nonce(keys_client["iv_c2s"], 1)
    encrypted = AESGCM(keys_client["key_c2s"]).encrypt(nonce_c2s, plaintext, None)
    decrypted = AESGCM(keys_server["key_c2s"]).decrypt(
        xor_nonce(keys_server["iv_c2s"], 1), encrypted, None
    )
    assert decrypted == plaintext, "Dekripsi gagal!"
    print(f"   Plaintext hasil dekripsi : {decrypted.decode('utf-8')}")
    print("\nSEMUA TAHAP BERHASIL!")


if __name__ == "__main__":
    main()
