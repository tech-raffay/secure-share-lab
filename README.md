# Secure Share Lab

Secure Share Lab is a Windows desktop application for secure file sharing and digital authentication. Registered profiles can exchange encrypted files, and each received package is checked for a valid certificate, signature and SHA-256 digest before it can be saved. The application also keeps a hash-linked audit of verified transfers and includes an interactive cryptography lab.

## Features

- Hybrid file encryption with AES-256-GCM or ChaCha20-Poly1305, and RSA-OAEP key wrapping
- RSA-PSS signatures over file metadata for origin and integrity checks
- A local X.509 certificate authority that issues signing and encryption certificates for each profile
- Passphrase-protected profile keys, with the authority key protected by Windows DPAPI
- A five-step verification process before a received file can be saved
- A hash-linked SQLite audit chain with validation and tamper simulation
- A cryptography lab covering Caesar cipher, P-256 ECDH, modular arithmetic and failure cases

## Getting started

Requires Python 3.12 with the Windows `py` launcher. Double-click **Start Secure Share Lab.cmd**, which installs the runtime dependencies on first launch. To set it up manually from PowerShell:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

The application runs offline after installation. Data is stored in `%LOCALAPPDATA%\Secure Share Lab` by default. Use `app.py --data-dir <folder>` to start with a separate workspace. Each workspace creates its own certificate authority, so the sender and recipient of a transfer need to use the same workspace.

## Usage

| Tab | Purpose |
|---|---|
| **Send** | Select a file, sender, recipient and cipher, then export an encrypted `.sfs` package. |
| **Receive** | Open a `.sfs` package, unlock the recipient profile and verify, decrypt and save the file. |
| **Identities** | Register profiles and inspect their signing and encryption certificates and key fingerprints. |
| **Audit** | Validate the transfer chain, inspect block hashes and simulate tampering on a temporary copy. |
| **Cryptography Lab** | Run classical and modern cryptography exercises and security failure tests. |

Two sample profiles are included, both using the passphrase `classroom-demo`. A sample input file is provided in [samples/transfer-brief.txt](samples/transfer-brief.txt).

### Verification process

When a package is received, the application runs these checks in order:

1. Validates the sender's certificate against the local authority, including identity, validity period and signing usage.
2. Unlocks the recipient's private RSA key with their passphrase and recovers the file key.
3. Verifies the authenticated-encryption tag and decrypts the package.
4. Verifies the RSA-PSS signature on the file metadata with the sender's certified signing key.
5. Recalculates the SHA-256 digest of the recovered file and compares it with the signed digest.

The file can only be saved once every check passes. Successful transfers are recorded in the audit chain. If a check fails, the application reports which step rejected the package.

## How it works

| Component | Implementation |
|---|---|
| File encryption | AES-256-GCM or ChaCha20-Poly1305 through `cryptography`. Every export uses a fresh 256-bit key and a 96-bit nonce. |
| Key distribution | RSA-OAEP with SHA-256 wraps the file key. The recipient's RSA public key comes from a validated X.509 certificate. |
| Origin and integrity | A separate RSA key signs the SHA-256 digest, file name and package header digest with RSA-PSS. |
| Audit | SQLite stores one hash-linked block per verified transfer. Each block contains a SHA-256 digest of its contents and the previous block's hash. |
| Cryptography lab | Caesar shift, P-256 ECDH with HKDF-SHA-256, GCD, modular exponentiation, modular inverse, prime-field multiplication and isolated failure cases. |

The `.sfs` format keeps the file name, digest, signature and plaintext inside the authenticated encryption. The authenticated header holds the transfer identifiers, cipher parameters, wrapped key and the sender's certificate. Individual files are limited to 25 MiB.

### Limitations

Secure Share Lab is an academic prototype. Trust is limited to the certificate authority created by each workspace, and the sample profiles have a publicly known passphrase. The audit chain detects broken links and edited records, but detecting a full rewrite or deletion of the latest blocks would require an externally trusted checkpoint.

## Project structure

```text
app.py                     application entry point
secure_share/security.py   encryption, signatures, certificates and package format
secure_share/store.py      profile storage and audit chain
secure_share/lab.py        cryptography lab exercises
secure_share/ui.py         desktop interface
tests/                     automated tests
tools/capture_evidence.py  screenshot and sample-result generator
samples/                   sample input file
evidence/                  test logs, sample results and screenshots
```

## Testing

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe -m tools.capture_evidence
```

Both commands run in temporary workspaces. Recorded results are in [evidence/test-results.txt](evidence/test-results.txt) and [evidence/sample-results.md](evidence/sample-results.md), with screenshots in [evidence/screenshots/](evidence/screenshots/). The full write-up is in the [project report](Project%20Report.pdf).
