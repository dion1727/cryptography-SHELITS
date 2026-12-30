"""Praktikum 1: Digital Signature RSA-PSS sesuai modul."""
from pathlib import Path
from cryptography.hazmat.primitives import serialization

from crypto_core import generate_rsa_key, sign_data, verify_data

OUT = Path("hasil_tanda_tangan")
OUT.mkdir(exist_ok=True)


def main():
    key = generate_rsa_key(2048)
    public = key.public_key()
    message = "Pesan praktikum SHELITS: nilai = 85\n".encode("utf-8")
    signature = sign_data(key, message)

    (OUT / "pesan_lab.txt").write_bytes(message)
    (OUT / "kunci_publik_lab.pem").write_bytes(
        public.public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    (OUT / "pesan_lab.sig").write_bytes(signature)

    print("Digital Signature RSA-PSS dengan SHA-256")
    print("Pesan asli       :", verify_data(public, message, signature))
    print("Pesan diubah     :", verify_data(public, message.replace(b"85", b"95"), signature))
    print("Kunci publik lain:", verify_data(generate_rsa_key(2048).public_key(), message, signature))
    print(f"Berkas hasil tersimpan di: {OUT.resolve()}")


if __name__ == "__main__":
    main()
