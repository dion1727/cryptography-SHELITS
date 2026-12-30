"""Praktikum 2: CSR, Root CA, sertifikat pengguna, dan lima skenario PKI."""
from datetime import timedelta
from pathlib import Path

from cryptography.hazmat.primitives import serialization

from crypto_core import (
    build_csr,
    build_root_certificate,
    generate_rsa_key,
    issue_user_certificate,
    sign_data,
    utc_now,
    validate_certificate,
    verify_data,
)

OUT = Path("hasil_pki")
OUT.mkdir(exist_ok=True)


def main():
    now = utc_now()
    ca_key = generate_rsa_key(2048)
    user_key = generate_rsa_key(2048)
    root = build_root_certificate(ca_key, "SHELITS Project Root CA", now)
    csr = build_csr(user_key, "Praktikan")
    if not csr.is_signature_valid:
        raise SystemExit("CSR tidak valid.")
    leaf = issue_user_certificate(csr, root, ca_key, "praktikan@example.test", now)

    (OUT / "praktikan.csr.pem").write_bytes(csr.public_bytes(serialization.Encoding.PEM))
    (OUT / "praktikan.cert.pem").write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    (OUT / "root_ca_lab.pem").write_bytes(root.public_bytes(serialization.Encoding.PEM))

    message = b"Sertifikat praktikum 001"
    signature = sign_data(user_key, message)
    other_ca = build_root_certificate(generate_rsa_key(2048), "SHELITS Project Root CA", now)
    expired_leaf = issue_user_certificate(
        csr, root, ca_key, "praktikan@example.test",
        now - timedelta(days=60), validity_days=30,
    )

    scenarios = [
        ("Normal", leaf, root, "praktikan@example.test", now, message, signature),
        ("Pesan diubah", leaf, root, "praktikan@example.test", now, message + b"!", signature),
        ("Root lain", leaf, other_ca, "praktikan@example.test", now, message, signature),
        ("Leaf kedaluwarsa", expired_leaf, root, "praktikan@example.test", now, message, signature),
        ("Email berbeda", leaf, root, "lain@example.test", now, message, signature),
    ]

    print("Skenario                 PKI       Signature   Keputusan")
    print("-" * 62)
    for label, cert, anchor, email, when, data, sig in scenarios:
        pki_ok = validate_certificate(cert, anchor, email, when, "Praktikan")["valid"]
        sig_ok = verify_data(cert.public_key(), data, sig)
        decision = "Terima" if pki_ok and sig_ok else "Tolak"
        print(f"{label:24} {str(pki_ok):9} {str(sig_ok):11} {decision}")

    print("\nTambahan: perubahan satu bit pada tanda tangan")
    changed = bytearray(signature)
    changed[len(changed) // 2] ^= 1
    print("Signature valid:", verify_data(leaf.public_key(), message, bytes(changed)))
    print(f"Berkas CSR, sertifikat, dan Root CA tersimpan di: {OUT.resolve()}")


if __name__ == "__main__":
    main()
