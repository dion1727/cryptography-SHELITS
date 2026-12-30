import base64
import json
import tempfile
import unittest
from pathlib import Path

import app as shelits_app
from crypto_core import (
    build_csr, build_root_certificate, canonical_json, generate_rsa_key,
    issue_user_certificate, sign_data, utc_now, validate_certificate, verify_data,
)


class CryptoCoreTests(unittest.TestCase):
    def test_signature_rejects_changed_message_and_key(self):
        key = generate_rsa_key(2048)
        data = b"pesan asli"
        signature = sign_data(key, data)
        self.assertTrue(verify_data(key.public_key(), data, signature))
        self.assertFalse(verify_data(key.public_key(), b"pesan berubah", signature))
        self.assertFalse(verify_data(generate_rsa_key().public_key(), data, signature))

    def test_certificate_requires_trusted_root_and_matching_email(self):
        now = utc_now()
        ca_key = generate_rsa_key()
        root = build_root_certificate(ca_key, "CA Uji", now)
        user_key = generate_rsa_key()
        csr = build_csr(user_key, "Praktikan")
        leaf = issue_user_certificate(csr, root, ca_key, "praktikan@example.test", now)
        self.assertTrue(validate_certificate(leaf, root, "praktikan@example.test", now, "Praktikan")["valid"])
        self.assertFalse(validate_certificate(leaf, root, "lain@example.test", now, "Praktikan")["valid"])
        wrong_root = build_root_certificate(generate_rsa_key(), "CA Uji", now)
        self.assertFalse(validate_certificate(leaf, wrong_root, "praktikan@example.test", now, "Praktikan")["valid"])

    def test_expired_certificate_is_rejected(self):
        now = utc_now()
        ca_key = generate_rsa_key()
        root = build_root_certificate(ca_key, "CA Uji", now)
        user_key = generate_rsa_key()
        csr = build_csr(user_key, "Praktikan")
        expired = issue_user_certificate(
            csr, root, ca_key, "praktikan@example.test",
            now=now.replace(year=now.year - 1), validity_days=30,
        )
        self.assertFalse(validate_certificate(expired, root, "praktikan@example.test", now, "Praktikan")["valid"])


class ApplicationFlowTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        base = Path(self.temp.name)
        self.patches = {
            "DATA": base,
            "CA_DIR": base / "ca",
            "IDENTITIES_DIR": base / "identities",
            "OUTBOX_DIR": base / "outbox",
            "INBOX_DIR": base / "inbox",
            "TRUST_DIR": base / "trusted_roots",
            "ACTIVITY_FILE": base / "activity.json",
            "ACCOUNTS_FILE": base / "accounts.json",
        }
        for key, value in self.patches.items():
            setattr(shelits_app, key, value)
        shelits_app.ensure_dirs()
        shelits_app.SESSIONS.clear()
        shelits_app.create_ca({"name": "CA Uji Aplikasi", "password": "RootPass123"})
        self.identity = shelits_app.create_identity({
            "name": "Pengirim Uji",
            "email": "pengirim@example.test",
            "password": "PrivatePass123",
            "ca_password": "RootPass123",
        })

    def tearDown(self):
        self.temp.cleanup()

    def test_signed_package_download_formats_keep_the_same_verifiable_content(self):
        sent = shelits_app.send_message({
            "sender_id": self.identity["id"],
            "password": "PrivatePass123",
            "recipient_email": "penerima@example.test",
            "subject": "Ekspor TXT",
            "message": "Paket harus bisa diunduh sebagai TXT.",
        })
        package = shelits_app.read_package(shelits_app.package_path(sent["id"]))
        self.assertTrue(sent["download_url"].endswith("?format=txt"))
        self.assertEqual(set(sent["download_urls"]), {"txt", "sigmsg", "json"})

        txt_bytes, txt_type, txt_name = shelits_app.export_signed_package(package, sent["id"])
        self.assertEqual(txt_type, "text/plain; charset=utf-8")
        self.assertTrue(txt_name.endswith(".txt"))
        txt_package = json.loads(txt_bytes.decode("utf-8"))
        self.assertTrue(shelits_app.verify_package(txt_package)["accepted"])
        imported_txt = shelits_app.import_message({"package": txt_package})
        imported_txt_package = shelits_app.read_package(shelits_app.package_path(imported_txt["id"]))
        self.assertTrue(shelits_app.verify_package(imported_txt_package)["accepted"])

        json_bytes, json_type, json_name = shelits_app.export_signed_package(package, sent["id"], "json")
        self.assertEqual(json_type, "application/json; charset=utf-8")
        self.assertTrue(json_name.endswith(".json"))
        self.assertEqual(json.loads(json_bytes.decode("utf-8")), package)

        sig_bytes, sig_type, sig_name = shelits_app.export_signed_package(package, sent["id"], "sigmsg")
        self.assertEqual(sig_type, "application/vnd.shelits.signed-message+json")
        self.assertTrue(sig_name.endswith(".sigmsg"))
        self.assertEqual(json.loads(sig_bytes.decode("utf-8")), package)

        with self.assertRaises(ValueError):
            shelits_app.export_signed_package(package, sent["id"], "exe")

    def test_signed_message_round_trip_with_attachment(self):
        sent = shelits_app.send_message({
            "sender_id": self.identity["id"],
            "password": "PrivatePass123",
            "recipient_email": "penerima@example.test",
            "subject": "Pesan uji",
            "message": "Isi pesan yang ditandatangani.",
            "attachment": {
                "name": "catatan.txt",
                "mime_type": "text/plain",
                "data_b64": base64.b64encode(b"isi lampiran").decode("ascii"),
            },
        })
        package = shelits_app.read_package(shelits_app.package_path(sent["id"]))
        result = shelits_app.verify_package(package)
        self.assertTrue(result["certificate_valid"])
        self.assertTrue(result["signature_valid"])
        self.assertTrue(result["accepted"])
        policy_mismatch = shelits_app.verify_package(package, "orang-lain@example.test")
        self.assertFalse(policy_mismatch["certificate_valid"])
        self.assertTrue(policy_mismatch["signature_valid"])
        self.assertFalse(policy_mismatch["accepted"])

        imported = shelits_app.import_message({"package": package})
        imported_package = shelits_app.read_package(shelits_app.package_path(imported["id"]))
        self.assertTrue(shelits_app.verify_package(imported_package)["accepted"])

        imported_package["payload"]["message"] = "Isi telah diubah."
        self.assertFalse(shelits_app.verify_package(imported_package)["signature_valid"])

    def test_remote_receiver_requires_explicit_root_trust(self):
        sent = shelits_app.send_message({
            "sender_id": self.identity["id"],
            "password": "PrivatePass123",
            "recipient_email": "remote@example.test",
            "subject": "Remote trust",
            "message": "Paket untuk instalasi lain.",
        })
        package = shelits_app.read_package(shelits_app.package_path(sent["id"]))
        root_pem = (shelits_app.CA_DIR / "root_ca_lab.pem").read_text("utf-8")

        receiver_base = Path(self.temp.name) / "receiver"
        shelits_app.DATA = receiver_base
        shelits_app.CA_DIR = receiver_base / "ca"
        shelits_app.IDENTITIES_DIR = receiver_base / "identities"
        shelits_app.OUTBOX_DIR = receiver_base / "outbox"
        shelits_app.INBOX_DIR = receiver_base / "inbox"
        shelits_app.TRUST_DIR = receiver_base / "trusted_roots"
        shelits_app.ACTIVITY_FILE = receiver_base / "activity.json"
        shelits_app.ensure_dirs()

        imported = shelits_app.import_message({"package": package})
        imported_path = shelits_app.package_path(imported["id"])
        self.assertFalse(shelits_app.verify_package(shelits_app.read_package(imported_path))["accepted"])

        shelits_app.import_trusted_root({"certificate_pem": root_pem})
        self.assertTrue(shelits_app.verify_package(shelits_app.read_package(imported_path))["accepted"])

    def test_accounts_use_salted_password_hash_and_separate_mailboxes(self):
        dion = shelits_app.register_account({
            "username": "dion",
            "name": "Dion",
            "email": "dion@shelits.local",
            "password": "DionPass123",
            "ca_password": "RootPass123",
        })
        paskal = shelits_app.register_account({
            "username": "paskal",
            "name": "Paskal",
            "email": "paskal@shelits.local",
            "password": "PaskalPass123",
            "ca_password": "RootPass123",
        })
        self.assertEqual(dion["username"], "dion")
        self.assertEqual(paskal["username"], "paskal")
        self.assertIsNotNone(shelits_app.authenticate_account("DION", "DionPass123"))
        self.assertIsNone(shelits_app.authenticate_account("dion", "wrong-password"))

        stored = (Path(self.temp.name) / "accounts.json").read_text("utf-8")
        self.assertNotIn("DionPass123", stored)
        self.assertNotIn("PaskalPass123", stored)
        self.assertIn("password_salt", stored)
        self.assertIn("password_hash", stored)

        sent = shelits_app.send_message({
            "sender_id": dion["identity_id"],
            "password": "DionPass123",
            "recipient_email": paskal["email"],
            "subject": "Pesan untuk Paskal",
            "message": "Pesan uji akun.",
        })
        self.assertTrue(sent["local_delivery"])
        self.assertEqual(len(shelits_app.message_rows("inbox", paskal["email"])), 1)
        self.assertEqual(len(shelits_app.message_rows("inbox", dion["email"])), 0)
        self.assertEqual(len(shelits_app.message_rows("outbox", dion["email"])), 1)
        self.assertEqual(len(shelits_app.message_rows("outbox", self.identity["email"])), 0)

    def test_lab_scenarios(self):
        result = shelits_app.run_lab_tests()
        self.assertEqual(result["total"], 7)
        self.assertEqual(result["passed"], 7)


class InterfaceContractTests(unittest.TestCase):
    def test_all_password_fields_have_visibility_control(self):
        html = (shelits_app.STATIC / "index.html").read_text(encoding="utf-8")
        script = (shelits_app.STATIC / "script.js").read_text(encoding="utf-8")
        self.assertEqual(html.count('type="password"'), 8)
        self.assertIn("function installPasswordVisibility()", script)
        self.assertIn('toggle.textContent = show ? "SEMBUNYIKAN" : "LIHAT";', script)

    def test_shelits_login_is_centered_and_rebranded(self):
        html = (shelits_app.STATIC / "index.html").read_text(encoding="utf-8")
        css = (shelits_app.STATIC / "style.css").read_text(encoding="utf-8")
        self.assertIn("<title>SHELITS Project | Digital Signature</title>", html)
        self.assertIn("place-items:center", css)
        self.assertIn(".auth-card h2", css)
        self.assertIn("text-align:center", css)

    def test_download_ui_uses_txt_as_primary_and_accepts_package_text_files(self):
        html = (shelits_app.STATIC / "index.html").read_text(encoding="utf-8")
        script = (shelits_app.STATIC / "script.js").read_text(encoding="utf-8")
        self.assertIn('accept=".txt,.sigmsg,.json,text/plain,application/json"', html)
        self.assertIn("Unduh TXT · utama", script)
        self.assertIn("responseData.message || responseData", script)
        self.assertIn("format=txt", script)

    def test_login_button_is_lower_and_uses_contrasting_gold_style(self):
        html = (shelits_app.STATIC / "index.html").read_text(encoding="utf-8")
        css = (shelits_app.STATIC / "style.css").read_text(encoding="utf-8")
        self.assertIn('class="button button-gold button-wide auth-login-submit"', html)
        self.assertIn(".auth-submit-row", css)
        self.assertIn(".auth-login-submit", css)

    def test_workspace_uses_single_screen_layout_and_new_background(self):
        html = (shelits_app.STATIC / "index.html").read_text(encoding="utf-8")
        css = (shelits_app.STATIC / "style.css").read_text(encoding="utf-8")
        self.assertIn('src="/shelits-pagoda.webp"', html)
        self.assertIn('/shelits-pagoda.webp', shelits_app.STATIC_FILES)
        self.assertTrue((shelits_app.STATIC / "shelits-pagoda.webp").is_file())
        self.assertIn("url('/shelits-pagoda.webp')", css)
        self.assertNotIn('/shelits-scene.svg', css)
        self.assertFalse((shelits_app.STATIC / "shelits-scene.svg").exists())
        self.assertIn(".main-content{margin:var(--top) 0 0 var(--sidebar);height:calc(100dvh - var(--top));overflow:hidden;scrollbar-width:none}", css)
        self.assertIn(".inner-page.active{display:flex;flex-direction:column;gap:13px}", css)


if __name__ == "__main__":
    unittest.main(verbosity=2)
