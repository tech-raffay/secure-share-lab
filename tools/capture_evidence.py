"""Capture submission evidence using a fresh temporary application workspace."""

from pathlib import Path
from tempfile import TemporaryDirectory

from PySide6.QtWidgets import QApplication

from secure_share.security import DEMO_PASSWORD, digest
from secure_share.store import Store
from secure_share.ui import SAMPLE, Window, apply_theme


def main():
    app = QApplication([])
    apply_theme(app)
    evidence = Path('evidence/screenshots')
    evidence.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory() as directory:
        work = Path(directory)
        window = Window(Store(work))
        window.resize(1240, 890)
        window.show()

        def capture(name):
            app.processEvents()
            if not window.grab().save(str(evidence / f'{name}.png')):
                raise OSError(f'Could not save screenshot {name}')

        window.sender_pw.setText(DEMO_PASSWORD)
        window.receiver_pw.setText(DEMO_PASSWORD)
        window.send_file.set_path(SAMPLE)
        for cipher, suffix in (('AES-GCM', 'aes'), ('ChaCha20-Poly1305', 'chacha')):
            window.nav['Send'].click()
            window.cipher.setCurrentText(cipher)
            package = work / f'{suffix}-transfer.sfs'
            assert window.export_package(package)
            if suffix == 'aes':
                capture('01-encryption')
            window.nav['Receive'].click()
            window.receive_file.set_path(package)
            result = window.verify_transfer()
            assert result.verified
            output = work / f'{suffix}-recovered.txt'
            assert window.save_verified(output)
            assert SAMPLE.read_bytes() == output.read_bytes()
            capture('02-receive-verification' if suffix == 'aes' else '03-chacha20-round-trip')
            print(f'{cipher} round trip: PASS | {digest(output.read_bytes())}')

        window.nav['Identities'].click()
        capture('04-certificate-inspection')
        window.nav['Audit'].click()
        assert window.check_audit().valid
        capture('05-audit-valid')
        window.refresh_audit(True)
        assert window.check_audit().first_invalid == 1
        capture('06-audit-tamper')
        window.nav['Cryptography Lab'].click()
        capture('07-caesar-cipher')
        window.tabs.setCurrentIndex(1)
        window.run_ecc()
        assert window.ecc_left.text() == window.ecc_right.text()
        capture('08-ecdh-key-agreement')
        window.tabs.setCurrentIndex(2)
        window.math_operation.setCurrentText('Modular inverse')
        capture('09-cryptographic-math')
        window.tabs.setCurrentIndex(3)
        for index, filename in enumerate(('10-wrong-key', '11-altered-ciphertext', '12-invalid-signature',
                                          '13-untrusted-certificate', '14-hash-mismatch',
                                          '15-certificate-identity-mismatch')):
            window.failure_case.setCurrentIndex(index)
            result = window.run_failure()
            assert result is not None and not result.verified and result.data is None
            capture(filename)
        window.close()
    print('Captured 15 application screenshots from a temporary workspace.')


if __name__ == '__main__':
    main()
