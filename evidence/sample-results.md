# Sample-file demonstration results

The desktop demonstration exchanged [transfer-brief.txt](../samples/transfer-brief.txt), a 326-byte file, between Muhammad Raffay and Bilal Ahmed. Both recovered files matched the input byte for byte. The original and recovered SHA-256 digest was `ebac10b881c7094ea05a5dfc8c7dfd2c8bdcf83e5e9b845b2ddc7ac88b88d328`.

| Case | Observed result | Evidence |
|---|---|---|
| AES-GCM round trip | Package exported. Certificate, key recovery, authenticated decryption, RSA-PSS signature, and SHA-256 checks passed. Recovered file saved. | [Export](screenshots/01-encryption.png) · [Receive](screenshots/02-receive-verification.png) |
| ChaCha20-Poly1305 round trip | The same five checks passed and the recovered file was saved. | [Receive](screenshots/03-chacha20-round-trip.png) |
| Wrong RSA private key | RSA-OAEP key recovery failed. The file remained blocked. | [Wrong key](screenshots/10-wrong-key.png) |
| Altered ciphertext | Authenticated decryption rejected the tag and blocked the file. | [Altered ciphertext](screenshots/11-altered-ciphertext.png) |
| Invalid signature | RSA-PSS verification failed after authenticated decryption and blocked the file. | [Invalid signature](screenshots/12-invalid-signature.png) |
| Untrusted authority | The sender certificate failed the issuer check and blocked the file. | [Untrusted certificate](screenshots/13-untrusted-certificate.png) |
| Signed digest differs from file digest | Signature verification passed, then the SHA-256 comparison failed and blocked the file. | [Hash mismatch](screenshots/14-hash-mismatch.png) |
| Certified key belongs to a different identity | The certificate failed the identity check and blocked the file. | [Identity mismatch](screenshots/15-certificate-identity-mismatch.png) |
| Modified earlier audit record | The saved chain validated with two transfers. Changing block 1 in a temporary copy made validation fail at block 1. | [Valid chain](screenshots/05-audit-valid.png) · [Tampered copy](screenshots/06-audit-tamper.png) |

The [automated test log](test-results.txt) also covers malformed packages, empty and binary files, certificate expiry and usage checks, profile registration, and audit replay handling.
