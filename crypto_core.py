"""Core RSA-PSS and X.509 helpers for the SHELITS practicum application."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def generate_rsa_key(key_size: int = 2048) -> rsa.RSAPrivateKey:
    if key_size < 2048:
        raise ValueError("Ukuran kunci RSA minimal 2048 bit.")
    return rsa.generate_private_key(public_exponent=65537, key_size=key_size)


def pss_padding() -> padding.PSS:
    return padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()),
        salt_length=32,
    )


def sign_data(private_key: rsa.RSAPrivateKey, data: bytes) -> bytes:
    return private_key.sign(data, pss_padding(), hashes.SHA256())


def verify_data(public_key: rsa.RSAPublicKey, data: bytes, signature: bytes) -> bool:
    try:
        public_key.verify(signature, data, pss_padding(), hashes.SHA256())
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def canonical_json(value: dict[str, Any]) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def common_name(name: str) -> x509.Name:
    return x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, name),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SHELITS Project"),
    ])


def build_root_certificate(
    ca_key: rsa.RSAPrivateKey,
    common_name_text: str = "SHELITS Project Root CA",
    now: datetime | None = None,
) -> x509.Certificate:
    now = now or utc_now()
    subject = common_name(common_name_text)
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )


def build_csr(
    user_key: rsa.RSAPrivateKey,
    display_name: str,
) -> x509.CertificateSigningRequest:
    subject = common_name(display_name)
    return (
        x509.CertificateSigningRequestBuilder()
        .subject_name(subject)
        .sign(user_key, hashes.SHA256())
    )


def issue_user_certificate(
    csr: x509.CertificateSigningRequest,
    root_certificate: x509.Certificate,
    ca_private_key: rsa.RSAPrivateKey,
    email: str,
    now: datetime | None = None,
    validity_days: int = 30,
) -> x509.Certificate:
    now = now or utc_now()
    if not csr.is_signature_valid:
        raise ValueError("Tanda tangan CSR tidak valid.")
    if not email or "@" not in email:
        raise ValueError("Alamat email tidak valid.")
    return (
        x509.CertificateBuilder()
        .subject_name(csr.subject)
        .issuer_name(root_certificate.subject)
        .public_key(csr.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=validity_days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectAlternativeName([x509.RFC822Name(email)]),
            critical=False,
        )
        .sign(ca_private_key, hashes.SHA256())
    )


def validate_certificate(
    leaf: x509.Certificate,
    trusted_root: x509.Certificate,
    expected_email: str,
    now: datetime | None = None,
    expected_name: str | None = None,
) -> dict[str, Any]:
    now = now or utc_now()
    reasons: list[str] = []
    root_public_key = trusted_root.public_key()
    leaf_public_key = leaf.public_key()
    if not isinstance(root_public_key, rsa.RSAPublicKey) or root_public_key.key_size < 2048:
        reasons.append("Root CA harus memakai kunci RSA minimal 2048 bit.")
    if not isinstance(leaf_public_key, rsa.RSAPublicKey) or leaf_public_key.key_size < 2048:
        reasons.append("Sertifikat pengguna harus memakai kunci RSA minimal 2048 bit.")
    try:
        if trusted_root.subject != trusted_root.issuer:
            reasons.append("Root CA bukan sertifikat self-signed.")
        else:
            trusted_root.verify_directly_issued_by(trusted_root)
    except (InvalidSignature, ValueError, TypeError):
        reasons.append("Tanda tangan Root CA tidak valid.")

    try:
        root_constraints = trusted_root.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value
        root_usage = trusted_root.extensions.get_extension_for_class(
            x509.KeyUsage
        ).value
        if not root_constraints.ca:
            reasons.append("Root CA tidak memiliki Basic Constraints CA=true.")
        if not root_usage.key_cert_sign:
            reasons.append("Root CA tidak memiliki izin keyCertSign.")
    except x509.ExtensionNotFound:
        reasons.append("Ekstensi keamanan Root CA tidak lengkap.")

    try:
        if not trusted_root.not_valid_before_utc <= now <= trusted_root.not_valid_after_utc:
            reasons.append("Root CA berada di luar masa berlaku.")
    except AttributeError:
        if not trusted_root.not_valid_before.replace(tzinfo=timezone.utc) <= now <= trusted_root.not_valid_after.replace(tzinfo=timezone.utc):
            reasons.append("Root CA berada di luar masa berlaku.")

    try:
        leaf.verify_directly_issued_by(trusted_root)
    except (InvalidSignature, ValueError, TypeError):
        reasons.append("Sertifikat pengguna tidak diterbitkan oleh Root CA tepercaya.")

    try:
        if not leaf.not_valid_before_utc <= now <= leaf.not_valid_after_utc:
            reasons.append("Sertifikat pengguna kedaluwarsa atau belum berlaku.")
    except AttributeError:
        if not leaf.not_valid_before.replace(tzinfo=timezone.utc) <= now <= leaf.not_valid_after.replace(tzinfo=timezone.utc):
            reasons.append("Sertifikat pengguna kedaluwarsa atau belum berlaku.")

    try:
        leaf_constraints = leaf.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value
        leaf_usage = leaf.extensions.get_extension_for_class(x509.KeyUsage).value
        if leaf_constraints.ca:
            reasons.append("Sertifikat pengguna tidak boleh bertindak sebagai CA.")
        if not leaf_usage.digital_signature:
            reasons.append("Sertifikat pengguna tidak mengizinkan digitalSignature.")
    except x509.ExtensionNotFound:
        reasons.append("Ekstensi keamanan sertifikat pengguna tidak lengkap.")

    try:
        emails = leaf.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value.get_values_for_type(x509.RFC822Name)
        if expected_email.casefold() not in [item.casefold() for item in emails]:
            reasons.append("Email pada sertifikat tidak cocok dengan pengirim.")
    except x509.ExtensionNotFound:
        reasons.append("Sertifikat tidak memiliki Subject Alternative Name.")

    if expected_name:
        names = leaf.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        if not names or names[0].value != expected_name:
            reasons.append("Nama pada sertifikat tidak cocok dengan pengirim.")

    return {
        "valid": not reasons,
        "reasons": reasons,
        "root_subject": trusted_root.subject.rfc4514_string(),
        "leaf_subject": leaf.subject.rfc4514_string(),
    }


def public_keys_match(
    private_key: rsa.RSAPrivateKey,
    certificate: x509.Certificate,
) -> bool:
    try:
        return private_key.public_key().public_numbers() == certificate.public_key().public_numbers()
    except (AttributeError, TypeError):
        return False


def private_key_pem_encrypted(
    private_key: rsa.RSAPrivateKey,
    password: str,
) -> bytes:
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(password.encode("utf-8")),
    )


def certificate_pem(certificate: x509.Certificate) -> bytes:
    return certificate.public_bytes(serialization.Encoding.PEM)


def csr_pem(csr: x509.CertificateSigningRequest) -> bytes:
    return csr.public_bytes(serialization.Encoding.PEM)
