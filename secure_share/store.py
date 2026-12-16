"""Local certificate registry and append-only transfer audit."""

from contextlib import contextmanager
from dataclasses import dataclass
import json
from pathlib import Path
import sqlite3

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from .security import (RAFFAY, BILAL, DEMO_PASSWORD, Identity, ShareError, canonical,
                       certificate_pem, digest, issue_certificate, make_authority, make_identity, private_pem,
                       utc_now, windows_protect)


GENESIS = '0' * 64


@dataclass(frozen=True)
class ChainResult:
    valid: bool
    first_invalid: int | None
    detail: str


def validate_chain(blocks):
    previous = GENESIS
    for index, block in enumerate(blocks, 1):
        try:
            body = {key: value for key, value in block.items() if key != 'hash'}
            if (body['index'] != index or body['previous'] != previous
                    or block['hash'] != digest(canonical(body))):
                return ChainResult(False, index, f'Block {index} has an invalid hash or previous link.')
            previous = block['hash']
        except (AttributeError, KeyError, TypeError, ValueError):
            return ChainResult(False, index, f'Block {index} has an invalid record format.')
    return ChainResult(True, None, f'{len(blocks)} blocks checked.' if blocks else 'No transfers recorded yet.')


class Store:
    def __init__(self, directory):
        directory = Path(directory)
        directory.mkdir(parents=True, exist_ok=True)
        self.path = directory / 'secure-share.sqlite3'
        with self.connection(write=True) as conn:
            conn.execute('CREATE TABLE IF NOT EXISTS authority (id INTEGER PRIMARY KEY, cert BLOB, key BLOB)')
            conn.execute('''CREATE TABLE IF NOT EXISTS identities (
                id TEXT PRIMARY KEY, name TEXT NOT NULL COLLATE NOCASE UNIQUE,
                signing_cert BLOB NOT NULL, wrapping_cert BLOB NOT NULL,
                signing_key BLOB NOT NULL, wrapping_key BLOB NOT NULL, demo INTEGER NOT NULL)''')
            conn.execute('''CREATE TABLE IF NOT EXISTS audit (
                block_id INTEGER PRIMARY KEY, transfer TEXT NOT NULL UNIQUE, record TEXT NOT NULL)''')
            row = conn.execute('SELECT cert, key FROM authority WHERE id = 1').fetchone()
            if row:
                self.root = x509.load_pem_x509_certificate(row[0])
                self._rename_demo_sender(conn, row[1])
            else:
                key, self.root = make_authority()
                conn.execute('INSERT INTO authority VALUES (1, ?, ?)',
                             (certificate_pem(self.root), windows_protect(private_pem(key))))
                for name in (RAFFAY, BILAL):
                    self._insert_identity(conn, make_identity(self.root, key, name, DEMO_PASSWORD, True))

    def _rename_demo_sender(self, conn, protected_key):
        row = conn.execute("SELECT id, signing_cert, wrapping_cert FROM identities WHERE demo = 1 AND name = ?",
                           ('Alice Khan',)).fetchone()
        if row is None:
            return
        identity_id, signing_cert, wrapping_cert = row
        name = RAFFAY
        suffix = 1
        while conn.execute('SELECT 1 FROM identities WHERE name = ?', (name,)).fetchone():
            name = f'{RAFFAY} (Demo {suffix})'
            suffix += 1
        authority_key = serialization.load_pem_private_key(windows_protect(protected_key, decrypt=True), None)
        certificates = []
        for original, purpose in ((signing_cert, 'sign'), (wrapping_cert, 'wrap')):
            public_key = x509.load_pem_x509_certificate(original).public_key()
            updated = issue_certificate(self.root, authority_key, public_key, identity_id, name, purpose)
            certificates.append(certificate_pem(updated))
        conn.execute('UPDATE identities SET name = ?, signing_cert = ?, wrapping_cert = ? WHERE id = ?',
                     (name, *certificates, identity_id))

    @contextmanager
    def connection(self, write=False):
        conn = sqlite3.connect(self.path, timeout=10)
        try:
            with conn:
                if write:
                    conn.execute('BEGIN IMMEDIATE')
                yield conn
        finally:
            conn.close()

    @staticmethod
    def _insert_identity(conn, identity):
        conn.execute('INSERT INTO identities VALUES (?, ?, ?, ?, ?, ?, ?)',
                     (identity.id, identity.name, identity.signing_cert, identity.wrapping_cert,
                      identity.signing_key, identity.wrapping_key, identity.demo))

    def register(self, name, password):
        with self.connection() as conn:
            locked_key = conn.execute('SELECT key FROM authority WHERE id = 1').fetchone()[0]
        key = serialization.load_pem_private_key(windows_protect(locked_key, decrypt=True), None)
        identity = make_identity(self.root, key, name.strip(), password)
        try:
            with self.connection(write=True) as conn:
                self._insert_identity(conn, identity)
        except sqlite3.IntegrityError as error:
            raise ShareError('A profile with this name already exists.') from error
        return identity

    def identities(self):
        with self.connection() as conn:
            rows = conn.execute('SELECT * FROM identities ORDER BY name COLLATE NOCASE').fetchall()
        return [Identity(*row) for row in rows]

    @staticmethod
    def _blocks(conn):
        blocks = []
        for number, transfer, record in conn.execute('SELECT block_id, transfer, record FROM audit ORDER BY block_id'):
            try:
                block = json.loads(record)
                if block['index'] != number or block['transfer'] != transfer:
                    block = None
            except (KeyError, TypeError, ValueError, RecursionError):
                block = None
            blocks.append(block)
        return blocks

    def blocks(self):
        with self.connection() as conn:
            return self._blocks(conn)

    def record(self, result, receiver):
        if not result.verified:
            raise ShareError('Only a verified transfer can be recorded.')
        with self.connection(write=True) as conn:
            blocks = self._blocks(conn)
            validation = validate_chain(blocks)
            if not validation.valid:
                raise ShareError(validation.detail)
            for existing in blocks:
                if existing['transfer'] == result.transfer_id:
                    if (existing['file'], existing['file_hash'], existing['sender'], existing['receiver']) != (
                            result.filename, result.recalculated_hash, result.sender, receiver.name):
                        raise ShareError('This transfer identifier conflicts with a recorded transfer.')
                    return None
            block = {'index': len(blocks) + 1, 'transfer': result.transfer_id,
                     'timestamp': utc_now().isoformat(timespec='seconds'),
                     'sender': result.sender, 'receiver': receiver.name, 'file': result.filename,
                     'file_hash': result.recalculated_hash, 'previous': blocks[-1]['hash'] if blocks else GENESIS}
            block['hash'] = digest(canonical(block))
            conn.execute('INSERT INTO audit VALUES (?, ?, ?)',
                         (block['index'], block['transfer'], canonical(block).decode('ascii')))
            return block['index']
