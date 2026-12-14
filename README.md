# Secure Share Lab

Secure File Sharing and Digital Authentication System for BS Computer Science, Semester 7. This Windows desktop prototype lets registered classroom profiles exchange an encrypted file and verify its certificate, signature, and SHA-256 digest. The app includes a transfer audit and an interactive cryptography lab.

## Run on Windows

Install Python 3.12 with the Windows `py` launcher, then double-click **Start Secure Share Lab.cmd**. The launcher installs the two runtime dependencies on first use. Manual PowerShell setup is also available from the project folder.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

The app runs offline after installation. The default workspace is `%LOCALAPPDATA%\Secure Share Lab`. Run `app.py --data-dir .\viva-workspace` through the same Python interpreter to start a fresh workspace. Each workspace generates its own certificate authority, so use the same workspace for both halves of a transfer.

## Five-minute viva walkthrough

1. Open **Send**. Choose Alice Khan as sender and Bilal Ahmed as recipient. Enter `classroom-demo`, use the sample file, choose **AES-GCM**, and export an `.sfs` package.
2. Open **Receive**. Select Bilal Ahmed, enter `classroom-demo`, browse for the package, and select **Verify and decrypt**. Point out the five checks and matching SHA-256 digests. Use **Save verified file** to recover the sample.
3. Repeat with **ChaCha20-Poly1305** to show the stream-cipher construction. In **Identities**, show the signing and recipient encryption certificates and their public-key fingerprints.
4. Open **Audit**, select **Validate chain**, and inspect a block’s previous and current hashes. Select **Simulate tampering** to find the first invalid block in a temporary copy. Select **View saved chain** to restore the persisted view.
5. In **Cryptography Lab**, show Caesar encryption and decryption, run ECDH key agreement, and calculate a modular inverse. In **Security tests**, try wrong key, altered ciphertext, invalid signature, and certificate identity mismatch. Each result identifies the verification step that blocked the transfer.

Both seeded demo profiles use `classroom-demo`. Register custom profiles under **Identities** with their own passphrases.

## How it works

| Component | Implementation |
|---|---|
| File encryption | AES-256-GCM or ChaCha20-Poly1305 through `cryptography`. Every export generates a fresh 256-bit key and a 96-bit nonce. |
| Key distribution | RSA-OAEP with SHA-256 wraps the file key. The recipient RSA public key comes from a validated X.509 certificate. |
| Origin and integrity | A separate RSA key signs the SHA-256 digest, file name, and package header digest with RSA-PSS. The receiver checks the issuer, validity, identity, and signing usage, verifies the signature, and recalculates the file digest. |
| Audit | SQLite persists one hash-linked block per verified transfer. Each block stores a SHA-256 digest of its contents and the previous block hash. |
| Classroom exercises | Caesar shift, P-256 ECDH with HKDF-SHA-256, GCD, modular exponentiation, modular inverse, prime-field multiplication, and isolated failure cases. |

The `.sfs` format keeps the file name, file digest, signature, and plaintext inside authenticated encryption. Its authenticated header contains transfer identifiers, cipher parameters, wrapped key, and the sender’s certificate. The app accepts individual files up to 25 MiB. Profile keys are encrypted with their passphrases and the local test authority key is protected using Windows DPAPI. The demo profiles are publicly unlockable for classroom use.

This is a local academic prototype. Its trust scope is the test authority created by the workspace. Its audit detects broken links and edited record contents. Detecting a full rewrite or tail deletion would require an externally trusted checkpoint.

## Submission evidence

- [Project report](Project%20Report.pdf)
- [Sample input](samples/transfer-brief.txt)
- [Automated test log](evidence/test-results.txt) and [sample-file results](evidence/sample-results.md)
- [Application screenshots](evidence/screenshots/), including both round trips, certificate inspection, valid and tampered audit chains, and the lab cases

Re-run the tests or regenerate the screenshots in temporary workspaces.

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe -m tools.capture_evidence
```
