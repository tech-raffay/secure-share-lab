from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from cryptography import x509
from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QFileDialog, QPushButton

from secure_share import lab
from secure_share.security import (
    RAFFAY, BILAL, CHECKS, CIPHERS, DEMO_PASSWORD, FAIL, PASS, SKIP, ShareError,
    demo_failure, digest, receive, seal, verify_certificate,
)
from secure_share.store import Store, validate_chain
from secure_share.ui import SAMPLE, Window, apply_theme


class ProjectTests(TestCase):
    @classmethod
    def setUpClass(cls):
        directory = TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.directory = Path(directory.name)
        cls.store = Store(cls.directory)
        profiles = {profile.name: profile for profile in cls.store.identities()}
        cls.raffay, cls.bilal = profiles[RAFFAY], profiles[BILAL]
        cls.sample = SAMPLE.read_bytes()

    def seal(self, cipher='AES-GCM', data=None):
        return seal(self.sample if data is None else data, SAMPLE.name, self.raffay, self.bilal,
                    self.store.root, DEMO_PASSWORD, cipher)

    def receive(self, package, user=None, password=DEMO_PASSWORD):
        return receive(package, user or self.bilal, self.store.root, password)

    def test_authenticated_round_trip_for_both_ciphers(self):
        for cipher in CIPHERS:
            with self.subTest(cipher=cipher):
                package = self.seal(cipher)
                self.assertNotIn(self.sample, package)
                self.assertNotIn(SAMPLE.name.encode(), package)
                self.assertNotEqual(package, self.seal(cipher))
                result = self.receive(package)
                self.assertTrue(result.verified)
                self.assertEqual(result.data, self.sample)
                self.assertEqual(result.original_hash, digest(self.sample))
                self.assertEqual(result.recalculated_hash, result.original_hash)

    def test_empty_and_binary_files(self):
        for data in (b'', bytes(range(256))):
            with self.subTest(length=len(data)):
                result = self.receive(self.seal(data=data))
                self.assertTrue(result.verified)
                self.assertEqual(data, result.data)

    def test_classroom_failures_block_plaintext(self):
        cases = {'Wrong key': 1, 'Altered ciphertext': 2, 'Invalid signature': 3,
                 'Untrusted certificate': 0, 'Certificate identity mismatch': 0, 'Hash mismatch': 4}
        for case, failure in cases.items():
            with self.subTest(case=case):
                result = demo_failure(case, self.sample, self.raffay, self.bilal, self.store.root)
                self.assertFalse(result.verified)
                self.assertIsNone(result.data)
                self.assertEqual([check.status for check in result.checks],
                                 [PASS] * failure + [FAIL] + [SKIP] * (len(CHECKS) - failure - 1))
                if case == 'Hash mismatch':
                    self.assertNotEqual(result.original_hash, result.recalculated_hash)
                if case == 'Certificate identity mismatch':
                    self.assertIn('identity', result.checks[0].detail)

    def test_demo_sender_rename_preserves_keys_and_old_packages(self):
        with TemporaryDirectory() as directory:
            with patch('secure_share.store.RAFFAY', 'Alice Khan'):
                original = Store(directory)
            profiles = {profile.name: profile for profile in original.identities()}
            old_sender, receiver = profiles['Alice Khan'], profiles[BILAL]
            old_package = seal(self.sample, SAMPLE.name, old_sender, receiver, original.root,
                               DEMO_PASSWORD, 'AES-GCM')
            original.record(receive(old_package, receiver, original.root, DEMO_PASSWORD), receiver)

            updated = Store(directory)
            sender = next(profile for profile in updated.identities() if profile.name == RAFFAY)
            self.assertEqual(sender.id, old_sender.id)
            self.assertEqual(sender.signing_key, old_sender.signing_key)
            self.assertEqual(sender.wrapping_key, old_sender.wrapping_key)
            self.assertTrue(receive(old_package, receiver, updated.root, DEMO_PASSWORD).verified)
            new_package = seal(self.sample, SAMPLE.name, sender, receiver, updated.root,
                               DEMO_PASSWORD, 'AES-GCM')
            self.assertEqual(receive(new_package, receiver, updated.root, DEMO_PASSWORD).sender, RAFFAY)
            self.assertTrue(validate_chain(updated.blocks()).valid)

    def test_wrong_profile_and_passphrase(self):
        package = self.seal()
        for result in (self.receive(package, self.raffay), self.receive(package, password='incorrect')):
            self.assertIsNone(result.data)
            self.assertEqual(result.checks[1].status, FAIL)

    def test_malformed_package_rejected(self):
        for package in (b'', b'not a secure share file', b'SFS1\x00\x00\x00\x02{}', self.seal()[:11]):
            with self.subTest(package=package):
                with self.assertRaises(ShareError):
                    self.receive(package)

    def test_certificate_identity_and_purpose_checks(self):
        certificate = x509.load_pem_x509_certificate(self.raffay.signing_cert)
        verify_certificate(certificate, self.store.root, self.raffay.id, 'sign')
        with self.assertRaisesRegex(ShareError, 'identity'):
            verify_certificate(certificate, self.store.root, self.bilal.id, 'sign')
        with self.assertRaisesRegex(ShareError, 'key usage'):
            verify_certificate(certificate, self.store.root, self.raffay.id, 'wrap')
        after_expiry = certificate.not_valid_after_utc + timedelta(seconds=1)
        with patch('secure_share.security.utc_now', return_value=after_expiry):
            with self.assertRaisesRegex(ShareError, 'validity period'):
                verify_certificate(certificate, self.store.root, self.raffay.id, 'sign')

    def test_registration_persists_and_private_key_is_encrypted(self):
        profile = self.store.register('Sana Ali', 'Sana-lab-2026')
        self.assertIn(b'ENCRYPTED PRIVATE KEY', profile.signing_key)
        self.assertIn(b'ENCRYPTED PRIVATE KEY', profile.wrapping_key)
        self.assertNotEqual(profile.signing_key, profile.wrapping_key)
        self.assertIn(profile.id, {item.id for item in Store(self.directory).identities()})
        with self.assertRaisesRegex(ShareError, 'already exists'):
            self.store.register('sana ali', 'another-passphrase')
        package = seal(self.sample, SAMPLE.name, profile, self.bilal, self.store.root,
                       'Sana-lab-2026', 'AES-GCM')
        self.assertEqual(self.receive(package).sender, profile.name)

    def test_audit_replay_and_tampering(self):
        initial = len(self.store.blocks())
        result = self.receive(self.seal())
        self.assertEqual(self.store.record(result, self.bilal), initial + 1)
        self.assertIsNone(self.store.record(result, self.bilal))
        with self.assertRaises(ShareError):
            self.store.record(replace(result, filename='different.txt'), self.bilal)
        next_result = self.receive(self.seal('ChaCha20-Poly1305'))
        self.assertEqual(self.store.record(next_result, self.bilal), initial + 2)
        original = self.store.blocks()
        changed = [{**original[0], 'file': 'changed.txt'}, *original[1:]]
        self.assertEqual(validate_chain(changed).first_invalid, 1)
        self.assertTrue(validate_chain(self.store.blocks()).valid)
        with TemporaryDirectory() as directory:
            changed_store = Store(directory)
            changed_store.record(result, self.bilal)
            with changed_store.connection(write=True) as conn:
                conn.execute('UPDATE audit SET record = ?', ('{"invalid":true}',))
            self.assertFalse(validate_chain(changed_store.blocks()).valid)
            with self.assertRaises(ShareError):
                changed_store.record(next_result, self.bilal)

    def test_classical_ecc_and_math(self):
        plain = 'Hello, Zz! 42'
        self.assertEqual(lab.caesar(plain, 1), 'Ifmmp, Aa! 42')
        self.assertEqual(lab.caesar(lab.caesar(plain, 3), -3), plain)
        first, second = lab.agreement()
        self.assertEqual(first, second)
        self.assertEqual(len(first), 64)
        for operation, args, expected in (
            ('GCD', (48, 18, 7), '6'), ('Modular exponentiation', (4, 13, 497), '445'),
            ('Modular inverse', (3, 0, 11), '4'), ('Finite-field multiplication', (5, 3, 7), '1'),
        ):
            with self.subTest(operation=operation):
                self.assertEqual(lab.math_result(operation, *args)[0], expected)
        with self.assertRaises(ShareError):
            lab.math_result('Modular inverse', 4, 0, 8)
        with self.assertRaises(ShareError):
            lab.math_result('Finite-field multiplication', 4, 4, 8)

    def test_desktop_buttons_export_verify_save_and_block(self):
        app = QApplication.instance() or QApplication([])
        apply_theme(app)
        window = Window(self.store)
        self.addCleanup(window.close)
        window.show()

        def click(text):
            control = next(button for button in window.findChildren(QPushButton)
                           if button.text() == text and button.isVisible())
            QTest.mouseClick(control, Qt.MouseButton.LeftButton)
            app.processEvents()

        package = self.directory / 'transfer.sfs'
        output = self.directory / 'recovered.txt'
        window.sender_pw.setText(DEMO_PASSWORD)
        click('Use sample file')
        with patch.object(QFileDialog, 'getSaveFileName', return_value=(str(package), '')):
            click('Encrypt and export package')
        self.assertTrue(package.exists())
        click('Receive')
        with patch.object(QFileDialog, 'getOpenFileName', return_value=(str(package), '')):
            click('Browse')
        window.receiver_pw.setText(DEMO_PASSWORD)
        click('Verify and decrypt')
        self.assertTrue(window.save_button.isEnabled())
        with patch.object(QFileDialog, 'getSaveFileName', return_value=(str(output), '')):
            click('Save verified file')
        self.assertEqual(output.read_bytes(), self.sample)
        untouched = self.store.blocks()
        data = package.read_bytes()
        package.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
        click('Verify and decrypt')
        self.assertFalse(window.save_button.isEnabled())
        self.assertEqual(self.store.blocks(), untouched)
        click('Audit')
        click('Simulate tampering')
        self.assertFalse(window.check_audit().valid)
        self.assertTrue(validate_chain(self.store.blocks()).valid)
