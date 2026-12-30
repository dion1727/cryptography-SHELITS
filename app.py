"""SHELITS Project: local web application for RSA-PSS and X.509 PKI practicum."""
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import hmac
import time
from http.cookies import SimpleCookie
import json
import mimetypes
import os
import re
import secrets
import threading
import webbrowser
from datetime import datetime, timezone, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit, parse_qs, quote

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from crypto_core import (
    build_csr,
    build_root_certificate,
    canonical_json,
    certificate_pem,
    generate_rsa_key,
    issue_user_certificate,
    private_key_pem_encrypted,
    public_keys_match,
    sign_data,
    utc_now,
    validate_certificate,
    verify_data,
)

ROOT = Path(__file__).resolve().parent
STATIC = ROOT / "static"
DATA = Path(os.environ.get("SHELITS_DATA_DIR", str(ROOT / "data")))
CA_DIR = DATA / "ca"
IDENTITIES_DIR = DATA / "identities"
OUTBOX_DIR = DATA / "outbox"
INBOX_DIR = DATA / "inbox"
TRUST_DIR = DATA / "trusted_roots"
ACTIVITY_FILE = DATA / "activity.json"
ACCOUNTS_FILE = DATA / "accounts.json"
SESSION_TTL = 60 * 60 * 12
SESSIONS: dict[str, dict] = {}
SESSION_LOCK = threading.RLock()
HOST = "127.0.0.1"
PORT = 8787
MAX_BODY = 8 * 1024 * 1024
MAX_ATTACHMENT = 4 * 1024 * 1024
LOCK = threading.RLock()
STATIC_FILES = {"/style.css", "/script.js", "/favicon.svg", "/shelits-pagoda.webp"}
ID_RE = re.compile(r"^[a-f0-9]{32}$")


def ensure_dirs() -> None:
    for folder in (DATA, CA_DIR, IDENTITIES_DIR, OUTBOX_DIR, INBOX_DIR, TRUST_DIR):
        folder.mkdir(parents=True, exist_ok=True)


def atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + ".tmp")
    temp.write_bytes(data)
    try:
        os.chmod(temp, 0o600)
    except OSError:
        pass
    os.replace(temp, path)


def write_json(path: Path, value: object) -> None:
    atomic_write(path, json.dumps(value, ensure_ascii=False, indent=2).encode("utf-8"))


def read_json(path: Path, default):
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text("utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def load_accounts() -> dict:
    accounts = read_json(ACCOUNTS_FILE, {})
    return accounts if isinstance(accounts, dict) else {}


def account_public(account: dict) -> dict:
    return {
        "username": account.get("username", ""),
        "name": account.get("name", ""),
        "email": account.get("email", ""),
        "identity_id": account.get("identity_id", ""),
    }


def register_account(body: dict) -> dict:
    if load_ca_certificate() is None:
        raise ValueError("Buat Root CA terlebih dahulu sebelum mendaftarkan akun.")
    username = str(body.get("username", "")).strip()
    name = str(body.get("name", "")).strip()
    email = str(body.get("email", "")).strip().lower()
    password = str(body.get("password", ""))
    ca_password = str(body.get("ca_password", ""))
    if not re.fullmatch(r"[A-Za-z0-9._-]{3,32}", username):
        raise ValueError("Username harus 3–32 karakter: huruf, angka, titik, garis bawah, atau tanda hubung.")
    if len(name) < 2 or len(name) > 80:
        raise ValueError("Nama harus terdiri dari 2 sampai 80 karakter.")
    if len(email) > 160 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        raise ValueError("Alamat email tidak valid.")
    if len(password) < 8:
        raise ValueError("Password akun minimal 8 karakter.")
    accounts = load_accounts()
    key = username.casefold()
    if key in accounts:
        raise ValueError("Username sudah digunakan.")
    if any(item.get("email", "").casefold() == email.casefold() for item in accounts.values()):
        raise ValueError("Email sudah digunakan akun lain.")

    identity = create_identity({
        "name": name,
        "email": email,
        "password": password,
        "ca_password": ca_password,
    })
    salt = secrets.token_bytes(16)
    iterations = 310_000
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations).hex()
    account = {
        "username": username,
        "name": name,
        "email": email,
        "identity_id": identity["id"],
        "password_salt": salt.hex(),
        "password_hash": digest,
        "password_iterations": iterations,
        "created_at": utc_now().isoformat(),
    }
    accounts[key] = account
    write_json(ACCOUNTS_FILE, accounts)
    log_activity("Akun dibuat", f"{username} · identitas X.509 diterbitkan", "success")
    return account_public(account)


def authenticate_account(username: str, password: str) -> dict | None:
    account = load_accounts().get(username.strip().casefold())
    if not account:
        return None
    try:
        salt = bytes.fromhex(account["password_salt"])
        iterations = int(account.get("password_iterations", 310_000))
        expected = str(account["password_hash"])
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations).hex()
    except (KeyError, ValueError, TypeError):
        return None
    if not hmac.compare_digest(actual, expected):
        return None
    return account


def create_session(username: str) -> str:
    token = secrets.token_urlsafe(32)
    with SESSION_LOCK:
        SESSIONS[token] = {"username": username.casefold(), "expires": time.time() + SESSION_TTL}
    return token


def destroy_session(token: str) -> None:
    if token:
        with SESSION_LOCK:
            SESSIONS.pop(token, None)


def session_account(token: str) -> dict | None:
    if not token:
        return None
    with SESSION_LOCK:
        session = SESSIONS.get(token)
        if not session:
            return None
        if session.get("expires", 0) < time.time():
            SESSIONS.pop(token, None)
            return None
    return load_accounts().get(session["username"])


def log_activity(title: str, detail: str, kind: str = "info") -> None:
    rows = read_json(ACTIVITY_FILE, [])
    rows.insert(0, {
        "at": utc_now().isoformat(),
        "title": title[:100],
        "detail": detail[:180],
        "kind": kind,
    })
    write_json(ACTIVITY_FILE, rows[:40])


def load_ca_certificate() -> x509.Certificate | None:
    path = CA_DIR / "root_ca_lab.pem"
    if not path.exists():
        return None
    return x509.load_pem_x509_certificate(path.read_bytes())


def load_ca_private_key(password: str):
    path = CA_DIR / "ca_private_key.pem.enc"
    if not path.exists():
        raise ValueError("Root CA belum dibuat.")
    try:
        return serialization.load_pem_private_key(path.read_bytes(), password=password.encode("utf-8"))
    except (TypeError, ValueError):
        raise ValueError("Password Root CA salah atau berkas kunci tidak dapat dibuka.") from None


def load_trusted_roots() -> list[x509.Certificate]:
    roots = []
    for path in sorted(TRUST_DIR.glob("*.pem")):
        try:
            roots.append(x509.load_pem_x509_certificate(path.read_bytes()))
        except (ValueError, OSError):
            continue
    return roots


def root_summary(cert: x509.Certificate) -> dict:
    constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    key_usage = []
    if usage.key_cert_sign:
        key_usage.append("keyCertSign")
    if usage.crl_sign:
        key_usage.append("cRLSign")
    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "serial": format(cert.serial_number, "X"),
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": cert.not_valid_after_utc.isoformat(),
        "basic_constraints": f"CA={str(constraints.ca).lower()}, path_length={constraints.path_length}",
        "key_usage": key_usage,
        "fingerprint": cert.fingerprint(hashes.SHA256()).hex(),
    }


def identity_folder(identity_id: str) -> Path:
    if not ID_RE.fullmatch(identity_id):
        raise ValueError("ID identitas tidak valid.")
    folder = IDENTITIES_DIR / identity_id
    if not folder.is_dir():
        raise ValueError("Identitas tidak ditemukan.")
    return folder


def identity_rows() -> list[dict]:
    rows = []
    for folder in IDENTITIES_DIR.iterdir():
        if not folder.is_dir() or not ID_RE.fullmatch(folder.name):
            continue
        meta = read_json(folder / "profile.json", {})
        cert_path = folder / "certificate.pem"
        if not cert_path.exists():
            continue
        try:
            cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
            constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
            usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
            san_emails = cert.extensions.get_extension_for_class(
                x509.SubjectAlternativeName
            ).value.get_values_for_type(x509.RFC822Name)
            key_usage = ["digitalSignature"] if usage.digital_signature else []
            rows.append({
                "id": folder.name,
                "name": meta.get("name", "Pengguna"),
                "email": meta.get("email", ""),
                "created_at": meta.get("created_at", ""),
                "serial": format(cert.serial_number, "X"),
                "expires_at": cert.not_valid_after_utc.isoformat(),
                "subject": cert.subject.rfc4514_string(),
                "issuer": cert.issuer.rfc4514_string(),
                "san": san_emails,
                "basic_constraints": f"CA={str(constraints.ca).lower()}",
                "key_usage": key_usage,
                "fingerprint": cert.fingerprint(hashes.SHA256()).hex()[:20].upper(),
            })
        except (ValueError, OSError):
            continue
    return sorted(rows, key=lambda item: item["name"].casefold())


def package_path(message_id: str) -> Path:
    if not ID_RE.fullmatch(message_id):
        raise ValueError("ID pesan tidak valid.")
    for folder in (INBOX_DIR, OUTBOX_DIR):
        candidate = folder / f"{message_id}.sigmsg"
        if candidate.exists():
            return candidate
    raise ValueError("Pesan tidak ditemukan.")


def read_package(path: Path) -> dict:
    try:
        raw = path.read_bytes()
        if len(raw) > MAX_BODY:
            raise ValueError("Paket pesan melebihi batas ukuran.")
        package = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ValueError("Format paket pesan tidak dapat dibaca.") from None
    if not isinstance(package, dict) or package.get("format") != "SHELITS-SIGNED-MESSAGE-1":
        raise ValueError("Format paket bukan pesan SHELITS yang didukung.")
    if not isinstance(package.get("payload"), dict):
        raise ValueError("Isi pesan tidak lengkap.")
    if not isinstance(package.get("certificate_pem"), str) or not isinstance(package.get("signature_b64"), str):
        raise ValueError("Sertifikat atau tanda tangan tidak tersedia.")
    return package



def export_signed_package(package: dict, message_id: str, export_format: str = "txt") -> tuple[bytes, str, str]:
    """Serialize the same signed package in interoperable download formats.

    TXT is the default and contains UTF-8 JSON text, so it remains readable
    in a text editor and can be imported by the receiver without conversion.
    """
    selected = (export_format or "txt").strip().lower().lstrip(".")
    serialized = json.dumps(package, ensure_ascii=False, indent=2).encode("utf-8")
    stem = f"pesan_{message_id[:8]}"
    if selected == "txt":
        return serialized, "text/plain; charset=utf-8", f"{stem}.txt"
    if selected == "json":
        return serialized, "application/json; charset=utf-8", f"{stem}.json"
    if selected == "sigmsg":
        return serialized, "application/vnd.shelits.signed-message+json", f"{stem}.sigmsg"
    raise ValueError("Format unduhan tidak didukung. Pilih TXT, JSON, atau SIGMSG.")


def verify_package(package: dict, expected_sender_email: str | None = None) -> dict:
    payload = package["payload"]
    reasons: list[str] = []
    claimed_email = str(payload.get("sender_email", ""))
    expected_email = (expected_sender_email or "").strip() or claimed_email
    email_policy_ok = not expected_sender_email or claimed_email.casefold() == expected_email.casefold()
    if not email_policy_ok:
        reasons.append("Email pengirim pada pesan tidak sesuai dengan email yang diharapkan penerima.")
    try:
        cert = x509.load_pem_x509_certificate(package["certificate_pem"].encode("utf-8"))
    except (ValueError, TypeError):
        return {
            "certificate_valid": False,
            "signature_valid": False,
            "accepted": False,
            "reasons": ["Sertifikat pengirim tidak dapat dibaca."],
            "trusted_root": None,
        }

    algorithm_ok = package.get("signature_algorithm") == "RSA-PSS with SHA-256"
    if not algorithm_ok:
        reasons.append("Parameter tanda tangan tidak sesuai dengan profil praktikum.")
    try:
        signature = base64.b64decode(package["signature_b64"], validate=True)
    except (binascii.Error, ValueError):
        signature = b""
        reasons.append("Format tanda tangan tidak valid.")

    try:
        data = canonical_json(payload)
        public_key = cert.public_key()
        signature_valid = (
            algorithm_ok
            and isinstance(public_key, rsa.RSAPublicKey)
            and public_key.key_size >= 2048
            and verify_data(public_key, data, signature)
        )
    except (ValueError, TypeError):
        signature_valid = False

    attachment = payload.get("attachment")
    if attachment:
        try:
            content = base64.b64decode(attachment["data_b64"], validate=True)
            actual_digest = hashlib.sha256(content).hexdigest()
            if actual_digest != attachment.get("sha256"):
                reasons.append("Digest lampiran tidak cocok.")
                signature_valid = False
        except (KeyError, TypeError, binascii.Error, ValueError):
            reasons.append("Lampiran tidak dapat dibaca.")
            signature_valid = False

    pki_result = None
    matched_root = None
    for root in load_trusted_roots():
        candidate = validate_certificate(
            cert,
            root,
            expected_email,
            expected_name=str(payload.get("sender_name", "")),
        )
        if candidate["valid"]:
            pki_result = candidate
            matched_root = root
            break
        if pki_result is None:
            pki_result = candidate

    if matched_root is None:
        certificate_valid = False
        if not load_trusted_roots():
            reasons.append("Belum ada Root CA tepercaya. Impor root_ca_lab.pem dari pengirim.")
        elif pki_result:
            reasons.extend(pki_result["reasons"])
        else:
            reasons.append("Tidak ada Root CA tepercaya yang cocok.")
    else:
        certificate_valid = email_policy_ok
        if not email_policy_ok:
            reasons.append("Identitas pengirim tidak sesuai dengan kebijakan penerima.")

    accepted = certificate_valid and signature_valid
    if not signature_valid and not any("tanda tangan" in item.lower() for item in reasons):
        reasons.append("Tanda tangan tidak cocok dengan isi pesan.")
    if not reasons and accepted:
        reasons.append("Sertifikat dipercaya dan tanda tangan cocok dengan seluruh isi pesan.")

    return {
        "certificate_valid": certificate_valid,
        "signature_valid": signature_valid,
        "accepted": accepted,
        "reasons": list(dict.fromkeys(reasons)),
        "trusted_root": root_summary(matched_root) if matched_root else None,
        "signer": {
            "name": payload.get("sender_name", ""),
            "email": payload.get("sender_email", ""),
            "serial": format(cert.serial_number, "X"),
        },
    }


def message_summary(message_id: str, path: Path, box: str) -> dict:
    try:
        package = read_package(path)
        payload = package.get("payload", {})
        attachment = payload.get("attachment")
        return {
            "id": message_id,
            "box": box,
            "sender_name": payload.get("sender_name", "Pengirim"),
            "sender_email": payload.get("sender_email", ""),
            "recipient_email": payload.get("recipient_email", ""),
            "subject": payload.get("subject", "Pesan tanpa subjek"),
            "sent_at": payload.get("sent_at", ""),
            "attachment_name": attachment.get("name") if isinstance(attachment, dict) else None,
        }
    except (ValueError, OSError):
        return {"id": message_id, "box": box, "subject": "Paket rusak", "sent_at": ""}


def message_rows(box: str, account_email: str | None = None) -> list[dict]:
    folder = INBOX_DIR if box == "inbox" else OUTBOX_DIR
    rows = []
    for path in folder.glob("*.sigmsg"):
        if not ID_RE.fullmatch(path.stem):
            continue
        row = message_summary(path.stem, path, box)
        if account_email:
            owner = row.get("recipient_email", "") if box == "inbox" else row.get("sender_email", "")
            if owner.casefold() != account_email.casefold():
                continue
        rows.append(row)
    return sorted(rows, key=lambda item: item.get("sent_at", ""), reverse=True)


def create_ca(body: dict) -> dict:
    if load_ca_certificate() is not None:
        raise ValueError("Root CA sudah tersedia. Tidak dibuat ulang agar identitas lama tetap valid.")
    name = str(body.get("name", "SHELITS Project Root CA")).strip()
    password = str(body.get("password", ""))
    if len(name) < 3 or len(name) > 80:
        raise ValueError("Nama Root CA harus terdiri dari 3 sampai 80 karakter.")
    if len(password) < 8:
        raise ValueError("Password Root CA minimal 8 karakter.")
    key = generate_rsa_key(2048)
    cert = build_root_certificate(key, name)
    atomic_write(CA_DIR / "ca_private_key.pem.enc", private_key_pem_encrypted(key, password))
    atomic_write(CA_DIR / "root_ca_lab.pem", certificate_pem(cert))
    fingerprint = cert.fingerprint(hashes.SHA256()).hex()
    atomic_write(TRUST_DIR / f"{fingerprint}.pem", certificate_pem(cert))
    log_activity("Root CA dibuat", f"{name} · RSA 2048 · berlaku 365 hari", "success")
    return root_summary(cert)


def create_identity(body: dict) -> dict:
    root = load_ca_certificate()
    if root is None:
        raise ValueError("Buat Root CA terlebih dahulu pada halaman PKI.")
    name = str(body.get("name", "")).strip()
    email = str(body.get("email", "")).strip()
    password = str(body.get("password", ""))
    ca_password = str(body.get("ca_password", ""))
    if len(name) < 2 or len(name) > 80:
        raise ValueError("Nama identitas harus terdiri dari 2 sampai 80 karakter.")
    if len(email) > 160 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        raise ValueError("Alamat email tidak valid.")
    if len(password) < 8:
        raise ValueError("Password kunci privat minimal 8 karakter.")
    ca_key = load_ca_private_key(ca_password)
    user_key = generate_rsa_key(2048)
    csr = build_csr(user_key, name)
    if not csr.is_signature_valid:
        raise ValueError("Tanda tangan CSR tidak valid.")
    cert = issue_user_certificate(csr, root, ca_key, email)
    identity_id = secrets.token_hex(16)
    folder = IDENTITIES_DIR / identity_id
    folder.mkdir(parents=True, exist_ok=False)
    atomic_write(folder / "private_key.pem.enc", private_key_pem_encrypted(user_key, password))
    atomic_write(folder / "request.csr.pem", csr.public_bytes(serialization.Encoding.PEM))
    atomic_write(folder / "certificate.pem", certificate_pem(cert))
    write_json(folder / "profile.json", {
        "name": name,
        "email": email,
        "created_at": utc_now().isoformat(),
    })
    log_activity("Identitas diterbitkan", f"{name} · sertifikat X.509 · RSA 2048", "success")
    return {
        "id": identity_id,
        "name": name,
        "email": email,
        "serial": format(cert.serial_number, "X"),
        "expires_at": cert.not_valid_after_utc.isoformat(),
        "fingerprint": cert.fingerprint(hashes.SHA256()).hex(),
    }


def send_message(body: dict) -> dict:
    identity_id = str(body.get("sender_id", ""))
    folder = identity_folder(identity_id)
    profile = read_json(folder / "profile.json", {})
    cert = x509.load_pem_x509_certificate((folder / "certificate.pem").read_bytes())
    password = str(body.get("password", ""))
    try:
        private_key = serialization.load_pem_private_key(
            (folder / "private_key.pem.enc").read_bytes(),
            password=password.encode("utf-8"),
        )
    except (TypeError, ValueError):
        raise ValueError("Password kunci privat salah.") from None
    if not public_keys_match(private_key, cert):
        raise ValueError("Kunci privat tidak cocok dengan sertifikat identitas.")

    trusted = False
    for root in load_trusted_roots():
        check = validate_certificate(
            cert, root, profile.get("email", ""),
            expected_name=profile.get("name", ""),
        )
        if check["valid"]:
            trusted = True
            break
    if not trusted:
        raise ValueError("Sertifikat pengirim tidak lolos pemeriksaan PKI.")

    recipient = str(body.get("recipient_email", "")).strip()
    subject = str(body.get("subject", "Pesan bertanda tangan")).strip() or "Pesan bertanda tangan"
    message = str(body.get("message", ""))
    if len(recipient) > 160 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", recipient):
        raise ValueError("Email penerima tidak valid.")
    if len(subject) > 120:
        raise ValueError("Subjek maksimal 120 karakter.")
    if len(message) > 50000:
        raise ValueError("Pesan maksimal 50.000 karakter.")
    attachment = body.get("attachment")
    attachment_value = None
    if attachment:
        try:
            filename = Path(str(attachment.get("name", "lampiran.bin"))).name
            mime_type = str(attachment.get("mime_type", "application/octet-stream"))[:100]
            if not re.fullmatch(r"[A-Za-z0-9.+-]+/[A-Za-z0-9.+-]+", mime_type):
                mime_type = "application/octet-stream"
            content = base64.b64decode(attachment.get("data_b64", ""), validate=True)
        except (AttributeError, binascii.Error, ValueError):
            raise ValueError("Format lampiran tidak valid.") from None
        if len(content) > MAX_ATTACHMENT:
            raise ValueError("Ukuran lampiran maksimal 4 MB.")
        attachment_value = {
            "name": filename[:140],
            "mime_type": mime_type,
            "data_b64": base64.b64encode(content).decode("ascii"),
            "sha256": hashlib.sha256(content).hexdigest(),
        }
    if not message.strip() and not attachment_value:
        raise ValueError("Isi pesan atau lampiran harus diisi.")

    message_id = secrets.token_hex(16)
    payload = {
        "message_id": message_id,
        "sender_name": profile["name"],
        "sender_email": profile["email"],
        "recipient_email": recipient,
        "subject": subject,
        "message": message,
        "sent_at": utc_now().isoformat(),
        "attachment": attachment_value,
    }
    signature = sign_data(private_key, canonical_json(payload))
    package = {
        "format": "SHELITS-SIGNED-MESSAGE-1",
        "signature_algorithm": "RSA-PSS with SHA-256",
        "certificate_pem": (folder / "certificate.pem").read_text("utf-8"),
        "payload": payload,
        "signature_b64": base64.b64encode(signature).decode("ascii"),
    }
    encoded = json.dumps(package, ensure_ascii=False, indent=2).encode("utf-8")
    atomic_write(OUTBOX_DIR / f"{message_id}.sigmsg", encoded)

    local_delivery = any(
        item.get("email", "").casefold() == recipient.casefold()
        for item in identity_rows()
    )
    if local_delivery:
        atomic_write(INBOX_DIR / f"{message_id}.sigmsg", encoded)
    log_activity("Pesan ditandatangani", f"Kepada {recipient} · RSA-PSS SHA-256", "success")
    if local_delivery:
        log_activity("Pesan masuk lokal", f"Pesan untuk {recipient} tersedia di kotak masuk.", "info")
    return {
        "id": message_id,
        "subject": subject,
        "recipient_email": recipient,
        "local_delivery": local_delivery,
        "download_url": f"/api/messages/{message_id}/download?format=txt",
        "download_urls": {
            "txt": f"/api/messages/{message_id}/download?format=txt",
            "sigmsg": f"/api/messages/{message_id}/download?format=sigmsg",
            "json": f"/api/messages/{message_id}/download?format=json",
        },
        "attachment_name": attachment_value["name"] if attachment_value else None,
        "algorithm": "RSA-PSS with SHA-256",
    }


def import_message(body: dict) -> dict:
    package = body.get("package")
    if not isinstance(package, dict):
        raise ValueError("Paket pesan tidak ditemukan.")
    encoded = json.dumps(package, ensure_ascii=False).encode("utf-8")
    if len(encoded) > MAX_BODY:
        raise ValueError("Paket pesan terlalu besar.")
    # Validate the package structure before storing it as untrusted input.
    read_tmp = package
    if read_tmp.get("format") != "SHELITS-SIGNED-MESSAGE-1" or not isinstance(read_tmp.get("payload"), dict):
        raise ValueError("Format paket pesan tidak dikenali.")
    payload = read_tmp["payload"]
    for field in ("sender_name", "sender_email", "recipient_email", "subject", "message", "sent_at"):
        if not isinstance(payload.get(field), str):
            raise ValueError(f"Kolom {field} tidak tersedia atau formatnya salah.")
    if len(payload["message"]) > 50000 or len(payload["subject"]) > 120:
        raise ValueError("Isi pesan atau subjek melebihi batas.")
    try:
        cert = x509.load_pem_x509_certificate(read_tmp["certificate_pem"].encode("utf-8"))
        if not isinstance(cert.public_key(), rsa.RSAPublicKey):
            raise ValueError("Sertifikat pengirim bukan RSA.")
        base64.b64decode(read_tmp["signature_b64"], validate=True)
    except (KeyError, ValueError, TypeError, binascii.Error):
        raise ValueError("Sertifikat atau tanda tangan dalam paket tidak valid.") from None
    attachment = payload.get("attachment")
    if attachment is not None:
        if not isinstance(attachment, dict):
            raise ValueError("Struktur lampiran tidak valid.")
        try:
            data = base64.b64decode(attachment["data_b64"], validate=True)
            if not isinstance(attachment.get("name"), str):
                raise ValueError("Nama lampiran tidak valid.")
        except (KeyError, TypeError, binascii.Error, ValueError):
            raise ValueError("Data lampiran tidak valid.") from None
        if len(data) > MAX_ATTACHMENT:
            raise ValueError("Lampiran melebihi 4 MB.")
    message_id = secrets.token_hex(16)
    atomic_write(INBOX_DIR / f"{message_id}.sigmsg", json.dumps(package, ensure_ascii=False, indent=2).encode("utf-8"))
    payload = package["payload"]
    log_activity("Paket pesan diimpor", f"Dari {payload.get('sender_email', 'pengirim')}. Menunggu verifikasi.", "info")
    return message_summary(message_id, INBOX_DIR / f"{message_id}.sigmsg", "inbox")


def import_trusted_root(body: dict) -> dict:
    pem = str(body.get("certificate_pem", ""))
    try:
        cert = x509.load_pem_x509_certificate(pem.encode("utf-8"))
        if cert.subject != cert.issuer:
            raise ValueError("Sertifikat yang diimpor bukan Root CA self-signed.")
        cert.verify_directly_issued_by(cert)
        constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        if not constraints.ca or not usage.key_cert_sign:
            raise ValueError("Sertifikat tidak memiliki izin Root CA.")
        if not isinstance(cert.public_key(), rsa.RSAPublicKey) or cert.public_key().key_size < 2048:
            raise ValueError("Root CA harus menggunakan RSA minimal 2048 bit.")
        if not cert.not_valid_before_utc <= utc_now() <= cert.not_valid_after_utc:
            raise ValueError("Root CA berada di luar masa berlaku.")
    except x509.ExtensionNotFound:
        raise ValueError("Ekstensi Root CA tidak lengkap.") from None
    except (InvalidSignature, ValueError, TypeError):
        raise ValueError("Sertifikat Root CA tidak valid.") from None
    fingerprint = cert.fingerprint(hashes.SHA256()).hex()
    atomic_write(TRUST_DIR / f"{fingerprint}.pem", certificate_pem(cert))
    log_activity("Root CA dipercaya", cert.subject.rfc4514_string(), "success")
    return root_summary(cert)


def run_lab_tests() -> dict:
    now = utc_now()
    ca_key = generate_rsa_key(2048)
    ca_cert = build_root_certificate(ca_key, "SHELITS Test Root CA", now)
    user_key = generate_rsa_key(2048)
    csr = build_csr(user_key, "Praktikan Uji")
    cert = issue_user_certificate(csr, ca_cert, ca_key, "praktikan@example.test", now)
    payload = {
        "sender_name": "Praktikan Uji",
        "sender_email": "praktikan@example.test",
        "recipient_email": "penerima@example.test",
        "message": "Pesan uji digital signature.",
        "sent_at": now.isoformat(),
        "attachment": None,
    }
    data = canonical_json(payload)
    signature = sign_data(user_key, data)
    public_key = cert.public_key()

    normal_pki = validate_certificate(cert, ca_cert, "praktikan@example.test", now, "Praktikan Uji")["valid"]
    rows = []

    def add(label, pki_ok, sig_ok, explanation):
        rows.append({
            "scenario": label,
            "pki": bool(pki_ok),
            "signature": bool(sig_ok),
            "accepted": bool(pki_ok and sig_ok),
            "explanation": explanation,
        })

    add("Pesan normal", normal_pki, verify_data(public_key, data, signature),
        "Sertifikat dipercaya dan byte pesan sesuai dengan tanda tangan.")
    changed_payload = dict(payload)
    changed_payload["message"] = "Pesan uji digital signature telah diubah."
    add("Pesan diubah", normal_pki, verify_data(public_key, canonical_json(changed_payload), signature),
        "Tanda tangan lama tidak cocok dengan isi pesan yang berubah.")
    other_key = generate_rsa_key(2048)
    add("Kunci publik berbeda", normal_pki, verify_data(other_key.public_key(), data, signature),
        "Kunci publik bukan pasangan dari kunci privat penanda tangan.")
    other_ca_key = generate_rsa_key(2048)
    other_ca = build_root_certificate(other_ca_key, "SHELITS Test Root CA", now)
    wrong_root_pki = validate_certificate(cert, other_ca, "praktikan@example.test", now, "Praktikan Uji")["valid"]
    add("Root CA lain", wrong_root_pki, verify_data(public_key, data, signature),
        "Tanda tangan pesan tetap cocok, tetapi penerbit tidak dipercaya.")
    expired_cert = issue_user_certificate(csr, ca_cert, ca_key, "praktikan@example.test",
                                          now - timedelta(days=60), validity_days=30)
    expired_pki = validate_certificate(expired_cert, ca_cert, "praktikan@example.test", now, "Praktikan Uji")["valid"]
    add("Sertifikat kedaluwarsa", expired_pki, verify_data(expired_cert.public_key(), data, signature),
        "Tanda tangan matematis cocok, tetapi sertifikat sudah kedaluwarsa.")
    email_pki = validate_certificate(cert, ca_cert, "alamat-lain@example.test", now, "Praktikan Uji")["valid"]
    add("Email berbeda", email_pki, verify_data(public_key, data, signature),
        "SAN pada sertifikat tidak cocok dengan identitas pengirim yang diharapkan.")
    flipped = bytearray(signature)
    flipped[len(flipped) // 2] ^= 1
    add("Satu bit tanda tangan diubah", normal_pki, verify_data(public_key, data, bytes(flipped)),
        "Perubahan satu bit membuat verifikasi RSA-PSS gagal.")

    return {
        "rows": rows,
        "passed": sum(1 for row in rows if row["accepted"] == (row["scenario"] == "Pesan normal")),
        "total": len(rows),
        "note": "Pengujian berjalan dengan pasangan kunci dan sertifikat sementara. Tidak mengubah identitas atau database aplikasi.",
    }


class Handler(BaseHTTPRequestHandler):
    server_version = "SHELITSLocal/1.0"

    def log_message(self, fmt, *args):
        # Request body sengaja tidak dicatat karena dapat memuat isi pesan.
        print("[SHELITS]", fmt % args)

    def send_bytes(self, status: int, data: bytes, content_type: str, filename: str | None = None,
                   extra_headers: list[tuple[str, str]] | None = None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
            "font-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'",
        )
        if filename:
            safe = re.sub(r"[^A-Za-z0-9._-]", "_", Path(filename).name)[:120] or "download"
            encoded_name = quote(Path(filename).name, safe="")
            self.send_header(
                "Content-Disposition",
                f'attachment; filename="{safe}"; filename*=UTF-8\'\'{encoded_name}'
            )
        for header_name, header_value in (extra_headers or []):
            self.send_header(header_name, header_value)
        self.end_headers()
        self.wfile.write(data)

    def send_json(self, status: int, value: object, extra_headers: list[tuple[str, str]] | None = None):
        self.send_bytes(
            status,
            json.dumps(value, ensure_ascii=False).encode("utf-8"),
            "application/json; charset=utf-8",
            extra_headers=extra_headers,
        )

    def request_token(self) -> str:
        try:
            cookie = SimpleCookie(self.headers.get("Cookie", ""))
            return cookie.get("SHELITS_SESSION").value if cookie.get("SHELITS_SESSION") else ""
        except Exception:
            return ""

    def request_account(self) -> dict | None:
        return session_account(self.request_token())

    def require_account(self) -> dict | None:
        account = self.request_account()
        if account is None:
            self.send_json(401, {"error": "Sesi login berakhir. Silakan masuk kembali."})
            return None
        return account

    def message_for_account(self, message_id: str, account: dict) -> tuple[Path, dict]:
        source = package_path(message_id)
        package = read_package(source)
        payload = package["payload"]
        email = account.get("email", "").casefold()
        if email not in {
            str(payload.get("sender_email", "")).casefold(),
            str(payload.get("recipient_email", "")).casefold(),
        }:
            raise PermissionError("Pesan ini bukan milik akun yang sedang masuk.")
        return source, package

    def read_body(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0 or length > MAX_BODY:
            raise ValueError("Ukuran permintaan tidak valid atau terlalu besar.")
        raw = self.rfile.read(length)
        try:
            value = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ValueError("Format data permintaan tidak valid.") from None
        if not isinstance(value, dict):
            raise ValueError("Data permintaan harus berupa objek.")
        return value

    def do_GET(self):
        path = urlsplit(self.path).path
        try:
            if path in ("/", "/index.html"):
                return self.send_bytes(200, (STATIC / "index.html").read_bytes(), "text/html; charset=utf-8")
            if path in STATIC_FILES:
                source = STATIC / path.lstrip("/")
                content_type = mimetypes.guess_type(str(source))[0] or "application/octet-stream"
                return self.send_bytes(200, source.read_bytes(), content_type)
            if path == "/api/auth/status":
                account = self.request_account()
                return self.send_json(200, {
                    "authenticated": account is not None,
                    "user": account_public(account) if account else None,
                    "setup_required": load_ca_certificate() is None,
                    "has_accounts": bool(load_accounts()),
                })
            if path.startswith("/api/"):
                account = self.require_account()
                if account is None:
                    return
            else:
                return self.send_json(404, {"error": "Halaman atau data tidak ditemukan."})

            if path == "/api/state":
                root = load_ca_certificate()
                roots = [root_summary(item) for item in load_trusted_roots()]
                identities = [item for item in identity_rows() if item["id"] == account.get("identity_id")]
                inbox = message_rows("inbox", account.get("email", ""))
                outbox = message_rows("outbox", account.get("email", ""))
                contacts = [
                    {"username": item.get("username", ""), "name": item.get("name", ""), "email": item.get("email", "")}
                    for item in load_accounts().values()
                    if item.get("email", "").casefold() != account.get("email", "").casefold()
                ]
                return self.send_json(200, {
                    "user": account_public(account),
                    "contacts": contacts,
                    "ca": root_summary(root) if root else None,
                    "trusted_roots": roots,
                    "identities": identities,
                    "inbox": inbox,
                    "outbox": outbox,
                    "activity": read_json(ACTIVITY_FILE, [])[:10],
                    "stats": {
                        "identities": len(identities),
                        "inbox": len(inbox),
                        "outbox": len(outbox),
                        "trusted_roots": len(roots),
                    },
                })
            if path == "/api/ca/root/download":
                cert = load_ca_certificate()
                if cert is None:
                    return self.send_json(404, {"error": "Root CA belum dibuat."})
                return self.send_bytes(200, certificate_pem(cert), "application/x-pem-file", "root_ca_lab.pem")
            if path == "/api/identities":
                rows = [item for item in identity_rows() if item["id"] == account.get("identity_id")]
                return self.send_json(200, {"identities": rows})
            if path.startswith("/api/identities/") and (path.endswith("/certificate") or path.endswith("/csr")):
                parts = path.strip("/").split("/")
                identity_id = parts[2]
                if identity_id != account.get("identity_id"):
                    return self.send_json(403, {"error": "Akun hanya dapat mengakses identitas miliknya."})
                folder = identity_folder(identity_id)
                if parts[-1] == "certificate":
                    return self.send_bytes(200, (folder / "certificate.pem").read_bytes(),
                                           "application/x-pem-file", f"certificate_{identity_id[:8]}.pem")
                return self.send_bytes(200, (folder / "request.csr.pem").read_bytes(),
                                       "application/pkcs10", f"request_{identity_id[:8]}.csr.pem")
            if path == "/api/messages":
                query = parse_qs(urlsplit(self.path).query)
                box = query.get("box", ["inbox"])[0]
                if box not in ("inbox", "outbox"):
                    return self.send_json(400, {"error": "Kotak pesan tidak dikenal."})
                return self.send_json(200, {"messages": message_rows(box, account.get("email", ""))})
            if path.startswith("/api/messages/"):
                parts = path.strip("/").split("/")
                message_id = parts[2] if len(parts) >= 3 else ""
                source, package = self.message_for_account(message_id, account)
                payload = package["payload"]
                if len(parts) == 4 and parts[3] == "download":
                    requested_format = parse_qs(urlsplit(self.path).query).get("format", ["txt"])[0]
                    content, content_type, filename = export_signed_package(
                        package, message_id, requested_format
                    )
                    return self.send_bytes(200, content, content_type, filename)
                if len(parts) == 4 and parts[3] == "attachment":
                    sender_email = str(payload.get("sender_email", "")).casefold()
                    recipient_email = str(payload.get("recipient_email", "")).casefold()
                    current_email = str(account.get("email", "")).casefold()
                    if current_email not in {sender_email, recipient_email}:
                        return self.send_json(403, {"error": "Lampiran ini bukan milik akun yang sedang masuk."})
                    result = verify_package(package)
                    if not result["accepted"]:
                        return self.send_json(403, {"error": "Lampiran hanya tersedia setelah sertifikat dan tanda tangan valid."})
                    attachment = payload.get("attachment")
                    if not attachment:
                        return self.send_json(404, {"error": "Pesan tidak memiliki lampiran."})
                    content = base64.b64decode(attachment["data_b64"], validate=True)
                    filename = Path(attachment["name"]).name
                    mime_type = str(attachment.get("mime_type", "application/octet-stream"))
                    if not re.fullmatch(r"[A-Za-z0-9.+-]+/[A-Za-z0-9.+-]+", mime_type):
                        mime_type = "application/octet-stream"
                    return self.send_bytes(200, content, mime_type, filename)
                if len(parts) == 3:
                    safe_payload = dict(payload)
                    attachment = safe_payload.get("attachment")
                    if isinstance(attachment, dict):
                        attachment = dict(attachment)
                        attachment.pop("data_b64", None)
                        safe_payload["attachment"] = attachment
                    return self.send_json(200, {
                        "id": message_id,
                        "payload": safe_payload,
                        "signature_algorithm": package.get("signature_algorithm"),
                    })
            return self.send_json(404, {"error": "Halaman atau data tidak ditemukan."})
        except PermissionError as exc:
            return self.send_json(403, {"error": str(exc)})
        except (ValueError, OSError, IndexError) as exc:
            return self.send_json(400, {"error": str(exc)})

    def do_POST(self):
        path = urlsplit(self.path).path
        try:
            body = self.read_body()
            with LOCK:
                if path == "/api/auth/register":
                    user = register_account(body)
                    token = create_session(user["username"])
                    return self.send_json(201, {"user": user}, [
                        ("Set-Cookie", f"SHELITS_SESSION={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_TTL}")
                    ])
                if path == "/api/auth/login":
                    account = authenticate_account(
                        str(body.get("username", "")),
                        str(body.get("password", "")),
                    )
                    if account is None:
                        return self.send_json(401, {"error": "Username atau password tidak sesuai."})
                    token = create_session(account["username"])
                    log_activity("Login", f"{account['username']} masuk ke aplikasi.", "info")
                    return self.send_json(200, {"user": account_public(account)}, [
                        ("Set-Cookie", f"SHELITS_SESSION={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_TTL}")
                    ])
                if path == "/api/auth/logout":
                    destroy_session(self.request_token())
                    return self.send_json(200, {"ok": True}, [
                        ("Set-Cookie", "SHELITS_SESSION=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0")
                    ])
                if path == "/api/ca/create":
                    if load_ca_certificate() is not None:
                        return self.send_json(409, {"error": "Root CA sudah dibuat dan tidak dapat ditimpa."})
                    return self.send_json(201, {"ca": create_ca(body)})

                account = self.require_account()
                if account is None:
                    return
                if path == "/api/identities/create":
                    return self.send_json(409, {"error": "Identitas dibuat otomatis saat akun didaftarkan."})
                if path == "/api/messages/send":
                    if str(body.get("sender_id", "")) != account.get("identity_id"):
                        return self.send_json(403, {"error": "Pengirim harus menggunakan identitas akun yang sedang masuk."})
                    return self.send_json(201, {"message": send_message(body)})
                if path == "/api/messages/import":
                    package = body.get("package")
                    payload = package.get("payload", {}) if isinstance(package, dict) else {}
                    if str(payload.get("recipient_email", "")).casefold() != account.get("email", "").casefold():
                        return self.send_json(403, {"error": "Paket ini tidak ditujukan kepada akun yang sedang masuk."})
                    return self.send_json(201, {"message": import_message(body)})
                if path == "/api/trust/import":
                    return self.send_json(201, {"root": import_trusted_root(body)})
                if path == "/api/tests/run":
                    return self.send_json(200, run_lab_tests())
                parts = path.strip("/").split("/")
                if len(parts) == 4 and parts[0] == "api" and parts[1] == "messages" and parts[3] == "verify":
                    _, package = self.message_for_account(parts[2], account)
                    if str(package["payload"].get("recipient_email", "")).casefold() != account.get("email", "").casefold():
                        return self.send_json(403, {"error": "Hanya penerima yang dapat memvalidasi pesan masuk."})
                    result = verify_package(package, str(body.get("expected_sender_email", "")))
                    log_activity("Verifikasi pesan", f"Hasil: {'diterima' if result['accepted'] else 'ditolak'}", "success" if result["accepted"] else "warning")
                    return self.send_json(200, result)
            return self.send_json(404, {"error": "Aksi tidak ditemukan."})
        except PermissionError as exc:
            return self.send_json(403, {"error": str(exc)})
        except ValueError as exc:
            return self.send_json(400, {"error": str(exc)})
        except (OSError, KeyError, TypeError) as exc:
            return self.send_json(500, {"error": f"Operasi tidak dapat diselesaikan: {exc}"})

    def do_HEAD(self):
        path = urlsplit(self.path).path
        if path in ("/", "/index.html"):
            return self.send_bytes(200, b"", "text/html; charset=utf-8")
        return self.send_json(404, {"error": "Tidak ditemukan."})


def main():
    parser = argparse.ArgumentParser(description="SHELITS Project local application")
    parser.add_argument("--no-browser", action="store_true", help="Jangan membuka browser otomatis.")
    parser.add_argument("--port", type=int, default=int(os.environ.get("SHELITS_PORT", PORT)))
    args = parser.parse_args()
    ensure_dirs()
    server = ThreadingHTTPServer((HOST, args.port), Handler)
    print("")
    print("SHELITS PROJECT")
    print(f"Buka aplikasi di http://{HOST}:{args.port}")
    print("Server hanya menerima koneksi dari komputer ini.")
    print("Tekan Ctrl+C untuk berhenti.")
    if not args.no_browser:
        threading.Timer(0.8, lambda: webbrowser.open(f"http://{HOST}:{args.port}")).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nSHELITS dihentikan.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
