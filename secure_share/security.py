"""Certified local identities and the authenticated transfer format."""

import base64
import binascii
import ctypes
from ctypes import wintypes
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path, PureWindowsPath
import re
import struct
from uuid import UUID, uuid4

from cryptography import x509
from cryptography.exceptions import InvalidSignature, InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.x509.oid import NameOID


MAX_FILE = 25 * 1024 * 1024
MAX_HEADER = 16 * 1024
MAX_PACKAGE = MAX_FILE + 2 * MAX_HEADER + 64
MAGIC = b'SFS1'
CIPHERS = {'AES-GCM': AESGCM, 'ChaCha20-Poly1305': ChaCha20Poly1305}
PASS = 'Passed'
FAIL = 'Failed'
SKIP = 'Skipped'
CHECKS = ('Sender certificate', 'Key recovery', 'Authenticated decryption',
          'Digital signature', 'SHA-256 integrity')
DEMO_PASSWORD = 'classroom-demo'
RAFFAY = 'Muhammad Raffay'
BILAL = 'Bilal Ahmed'


class ShareError(Exception):
    """An expected input, format, or security verification error."""


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')


def digest(value):
    return hashlib.sha256(value).hexdigest()


def read_bounded(path, limit=MAX_FILE):
    with Path(path).open('rb') as source:
        data = source.read(limit + 1)
    if len(data) > limit:
        raise ShareError('This file is larger than the supported transfer size of 25 MiB.')
    return data


def certificate_pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM)


def fingerprint(cert):
    public_key = cert.public_key().public_bytes(serialization.Encoding.DER,
                                                serialization.PublicFormat.SubjectPublicKeyInfo)
    return digest(public_key)


def generate_rsa():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def utc_now():
    return datetime.now(timezone.utc)


def oaep():
    return padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def pss():
    return padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=hashes.SHA256.digest_size)


def encode_binary(data):
    return base64.b64encode(data).decode('ascii')


def decode_binary(value):
    return base64.b64decode(value, validate=True)


class _DataBlob(ctypes.Structure):
    _fields_ = [('size', wintypes.DWORD), ('data', ctypes.POINTER(ctypes.c_ubyte))]


def windows_protect(data, decrypt=False):
    """Protect the local certificate-authority key with the Windows account."""
    if os.name != 'nt':
        raise ShareError('This build requires Windows to protect the local authority key.')
    crypt = ctypes.WinDLL('crypt32', use_last_error=True)
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    operation = crypt.CryptUnprotectData if decrypt else crypt.CryptProtectData
    operation.argtypes = [ctypes.POINTER(_DataBlob), ctypes.c_void_p, ctypes.c_void_p,
                          ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_DataBlob)]
    operation.restype = wintypes.BOOL
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    kernel.LocalFree.restype = ctypes.c_void_p
    buffer = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
    source, output = _DataBlob(len(data), buffer), _DataBlob()
    if not operation(ctypes.byref(source), None, None, None, None, 1, ctypes.byref(output)):
        raise ShareError('Windows could not unlock the local certificate authority for this account.')
    try:
        return ctypes.string_at(output.data, output.size)
    finally:
        kernel.LocalFree(output.data)


def private_pem(key, password=None):
    encryption = (serialization.BestAvailableEncryption(password.encode('utf-8'))
                  if password else serialization.NoEncryption())
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encryption)


def private_key(pem, password):
    try:
        return serialization.load_pem_private_key(pem, password.encode('utf-8'))
    except (TypeError, ValueError) as error:
        raise ShareError('The passphrase could not unlock this profile.') from error


def make_authority(organization='Secure Share Lab Root'):
    key = generate_rsa()
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, organization)])
    now = utc_now()
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False),
                           critical=True)
            .sign(key, hashes.SHA256()))
    return key, cert


def issue_certificate(root, authority_key, public_key, identity, name, purpose):
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = utc_now()
    return (x509.CertificateBuilder().subject_name(subject).issuer_name(root.subject)
            .public_key(public_key).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([
                x509.UniformResourceIdentifier(f'urn:uuid:{identity}')]), critical=False)
            .add_extension(x509.KeyUsage(purpose == 'sign', False, purpose == 'wrap',
                                         False, False, False, False, False, False), critical=True)
            .sign(authority_key, hashes.SHA256()))


def verify_certificate(cert, root, identity, purpose):
    now = utc_now()
    for item in (cert, root):
        if not item.not_valid_before_utc <= now <= item.not_valid_after_utc:
            raise ShareError('Certificate validity period check failed.')
    try:
        cert.verify_directly_issued_by(root)
        ca = root.extensions.get_extension_for_class(x509.BasicConstraints).value
        root_usage = root.extensions.get_extension_for_class(x509.KeyUsage).value
        leaf = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        identities = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except (ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm,
            x509.ExtensionNotFound, x509.DuplicateExtension) as error:
        raise ShareError('Certificate does not chain to the trusted lab authority.') from error
    if (not ca.ca or not root_usage.key_cert_sign or leaf.ca
            or (purpose == 'sign' and not usage.digital_signature)
            or (purpose == 'wrap' and not usage.key_encipherment)):
        raise ShareError('Certificate is not valid for the requested key usage.')
    if identities.get_values_for_type(x509.UniformResourceIdentifier) != [f'urn:uuid:{identity}']:
        raise ShareError('Certificate identity does not match the selected profile.')
    try:
        public_key = cert.public_key()
    except (UnsupportedAlgorithm, ValueError) as error:
        raise ShareError('Certificate public key could not be loaded.') from error
    if not isinstance(public_key, rsa.RSAPublicKey) or public_key.key_size < 2048:
        raise ShareError('Certificate does not contain a supported RSA public key.')
    return public_key


@dataclass(frozen=True)
class Identity:
    id: str
    name: str
    signing_cert: bytes
    wrapping_cert: bytes
    signing_key: bytes
    wrapping_key: bytes
    demo: bool


@dataclass(frozen=True)
class Check:
    name: str
    status: str
    detail: str


@dataclass(frozen=True)
class ReceiveResult:
    checks: tuple
    sender: str = ''
    filename: str = ''
    original_hash: str = ''
    recalculated_hash: str = ''
    transfer_id: str = ''
    data: bytes | None = None

    @property
    def verified(self):
        return self.data is not None and all(check.status == PASS for check in self.checks)


def make_identity(root, authority_key, name, password, demo=False):
    if not 2 <= len(name) <= 60 or any(not char.isprintable() for char in name):
        raise ShareError('Enter a printable profile name between 2 and 60 characters.')
    if not 8 <= len(password) <= 128:
        raise ShareError('Use a passphrase between 8 and 128 characters.')
    identity = str(uuid4())
    signing, wrapping = generate_rsa(), generate_rsa()
    sign_cert = issue_certificate(root, authority_key, signing.public_key(), identity, name, 'sign')
    wrap_cert = issue_certificate(root, authority_key, wrapping.public_key(), identity, name, 'wrap')
    return Identity(identity, name, certificate_pem(sign_cert), certificate_pem(wrap_cert),
                    private_pem(signing, password), private_pem(wrapping, password), demo)


def _frame(metadata, body):
    return struct.pack('>I', len(metadata)) + metadata + body


def _unframe(data):
    if len(data) < 4:
        raise ShareError('The transfer is incomplete.')
    length = struct.unpack_from('>I', data)[0]
    if not 2 <= length <= MAX_HEADER or len(data) < 4 + length:
        raise ShareError('Transfer metadata has an invalid length.')
    metadata = bytes(data[4:4 + length])
    parsed = json.loads(metadata)
    if not isinstance(parsed, dict) or canonical(parsed) != metadata:
        raise ShareError('Transfer metadata is invalid.')
    return metadata, parsed, data[4 + length:]


def _valid_id(value):
    return isinstance(value, str) and str(UUID(value)) == value


def _safe_filename(name):
    if (not isinstance(name, str) or not 1 <= len(name) <= 255 or name[-1] in '. '
            or any(not char.isprintable() or char in '<>:"/\\|?*' for char in name)
            or PureWindowsPath(name).is_reserved()):
        raise ShareError('The file name is unsupported. Use a regular Windows file name.')
    return name


def _seal(data, filename, sender, receiver, root, password, cipher, *, fixture=None):
    if cipher not in CIPHERS or len(data) > MAX_FILE:
        raise ShareError('Select a supported cipher and a file up to 25 MiB.')
    _safe_filename(filename)
    if sender.id == receiver.id:
        raise ShareError('Select a different recipient.')

    sign_cert = x509.load_pem_x509_certificate(sender.signing_cert)
    wrap_cert = x509.load_pem_x509_certificate(receiver.wrapping_cert)
    verify_certificate(sign_cert, root, sender.id, 'sign')
    wrap_key = verify_certificate(wrap_cert, root, receiver.id, 'wrap')
    signing_key = private_key(sender.signing_key, password)
    key = CIPHERS[cipher].generate_key() if cipher == 'ChaCha20-Poly1305' else AESGCM.generate_key(256)
    nonce = os.urandom(12)
    displayed_cert = sender.signing_cert
    if fixture == 'Untrusted certificate':
        other_key, other_root = make_authority('Untrusted Demo Root')
        displayed_cert = certificate_pem(issue_certificate(other_root, other_key, signing_key.public_key(),
                                                         sender.id, sender.name, 'sign'))
    elif fixture == 'Certificate identity mismatch':
        displayed_cert = receiver.signing_cert
    header = canonical({'cipher': cipher, 'sender': sender.id, 'recipient': receiver.id,
                        'transfer': str(uuid4()), 'certificate': displayed_cert.decode('ascii'),
                        'recipient_key': fingerprint(wrap_cert), 'nonce': encode_binary(nonce),
                        'wrapped_key': encode_binary(wrap_key.encrypt(key, oaep()))})
    file_hash = digest(data) if fixture != 'Hash mismatch' else '0' * 64
    manifest = {'filename': filename, 'sha256': file_hash, 'header_sha256': digest(MAGIC + header)}
    signature = signing_key.sign(canonical(manifest), pss(), hashes.SHA256())
    if fixture == 'Invalid signature':
        signature = bytes([signature[0] ^ 1]) + signature[1:]
    contents = _frame(canonical({'manifest': manifest, 'signature': encode_binary(signature)}), data)
    encrypted = CIPHERS[cipher](key).encrypt(nonce, contents, MAGIC + header)
    return MAGIC + _frame(header, encrypted)


def seal(data, filename, sender, receiver, root, password, cipher):
    return _seal(data, filename, sender, receiver, root, password, cipher)


def receive(package, receiver, root, password):
    checks = []
    details = {}

    def add(status, description):
        checks.append(Check(CHECKS[len(checks)], status, description))

    def rejected(reason):
        add(FAIL, reason)
        while len(checks) < len(CHECKS):
            add(SKIP, 'An earlier check failed.')
        return ReceiveResult(tuple(checks), **details)

    if not package.startswith(MAGIC) or len(package) > MAX_PACKAGE:
        raise ShareError('Select a supported .sfs transfer package.')
    try:
        header, fields, encrypted = _unframe(package[len(MAGIC):])
        cipher = CIPHERS[fields['cipher']]
        if not all(_valid_id(fields[name]) for name in ('sender', 'recipient', 'transfer')):
            raise ShareError('The package contains invalid identity or transfer identifiers.')
        nonce, wrapped_key = decode_binary(fields['nonce']), decode_binary(fields['wrapped_key'])
        if len(nonce) != 12 or len(encrypted) < 20:
            raise ShareError('The package has invalid encryption metadata.')
        cert = x509.load_pem_x509_certificate(fields['certificate'].encode('ascii'))
    except (KeyError, ValueError, AttributeError, TypeError, RecursionError, binascii.Error) as error:
        raise ShareError('The transfer header could not be read.') from error

    try:
        signing_key = verify_certificate(cert, root, fields['sender'], 'sign')
        name = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    except (ShareError, IndexError, ValueError) as error:
        return rejected(str(error))
    details['sender'] = name
    details['transfer_id'] = fields['transfer']
    add(PASS, f'{name} · trusted issuer, valid dates and signing usage.')

    my_cert = x509.load_pem_x509_certificate(receiver.wrapping_cert)
    if fields['recipient'] != receiver.id or fields['recipient_key'] != fingerprint(my_cert):
        return rejected('This transfer was encrypted for a different recipient key.')
    try:
        key = private_key(receiver.wrapping_key, password).decrypt(wrapped_key, oaep())
    except ShareError as error:
        return rejected(str(error))
    except ValueError:
        return rejected('RSA-OAEP could not recover the file key.')
    if len(key) != 32:
        return rejected('The recovered file key has an invalid size.')
    add(PASS, 'RSA-OAEP recovered the file key for this profile.')

    try:
        plaintext = cipher(key).decrypt(nonce, encrypted, MAGIC + header)
    except InvalidTag:
        return rejected('The authentication tag failed. The ciphertext or key was altered.')
    add(PASS, f'{fields["cipher"]} verified the authentication tag.')

    try:
        _, content, data = _unframe(plaintext)
        manifest = content['manifest']
        filename = _safe_filename(manifest['filename'])
        expected = manifest['sha256']
        if (not isinstance(expected, str) or not re.fullmatch('[0-9a-f]{64}', expected)
                or manifest['header_sha256'] != digest(MAGIC + header) or len(data) > MAX_FILE):
            raise ShareError('The signed file metadata does not match this package.')
        signing_key.verify(decode_binary(content['signature']), canonical(manifest), pss(), hashes.SHA256())
    except InvalidSignature:
        return rejected('RSA-PSS rejected the signature for the signed file metadata.')
    except (ShareError, KeyError, TypeError, ValueError, RecursionError, binascii.Error):
        return rejected('The signed file metadata could not be verified.')
    add(PASS, 'RSA-PSS authenticated the sender’s signed file digest.')

    actual = digest(data)
    details.update(filename=filename, original_hash=expected, recalculated_hash=actual)
    if not hmac.compare_digest(expected, actual):
        return rejected('The signed SHA-256 digest differs from the decrypted file digest.')
    add(PASS, 'The original and recalculated SHA-256 digests match.')
    return ReceiveResult(tuple(checks), data=bytes(data), **details)


def demo_failure(case, data, sender, receiver, root):
    package = _seal(data, 'lab-sample.txt', sender, receiver, root, DEMO_PASSWORD,
                    'AES-GCM', fixture=case)
    if case == 'Altered ciphertext':
        package = package[:-1] + bytes([package[-1] ^ 1])
    if case == 'Wrong key':
        receiver = replace(receiver, wrapping_key=private_pem(generate_rsa(), DEMO_PASSWORD))
    return receive(package, receiver, root, DEMO_PASSWORD)
