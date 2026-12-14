"""Educational demonstrations used by the desktop Cryptography Lab."""

import math

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .security import digest, ShareError


def caesar(text, shift):
    output = []
    for char in text:
        if 'A' <= char <= 'Z':
            start = ord('A')
        elif 'a' <= char <= 'z':
            start = ord('a')
        else:
            output.append(char)
            continue
        output.append(chr(start + (ord(char) - start + shift) % 26))
    return ''.join(output)


def agreement():
    alice = ec.generate_private_key(ec.SECP256R1())
    bilal = ec.generate_private_key(ec.SECP256R1())
    fingerprints = []
    for private, peer in ((alice, bilal.public_key()), (bilal, alice.public_key())):
        secret = private.exchange(ec.ECDH(), peer)
        key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                   info=b'Secure Share Lab ECDH lesson v1').derive(secret)
        fingerprints.append(digest(key))
    return tuple(fingerprints)


def math_result(operation, a, b, modulus):
    if operation == 'GCD':
        steps = []
        left, right = abs(a), abs(b)
        while right:
            quotient, remainder = divmod(left, right)
            steps.append(f'{left} = {quotient} × {right} + {remainder}')
            left, right = right, remainder
        return str(math.gcd(a, b)), '\n'.join(steps) or 'The second operand is zero.'
    if operation == 'Modular exponentiation':
        return str(pow(a, b, modulus)), f'{a}^{b} mod {modulus}\nRSA uses modular powers for its public and private operations.'
    if operation == 'Modular inverse':
        if math.gcd(a, modulus) != 1:
            raise ShareError(f'An inverse exists only when gcd({a}, {modulus}) = 1.')
        inverse = pow(a, -1, modulus)
        return str(inverse), f'({a} × {inverse}) mod {modulus} = 1\nThe inverse solves multiplication back to 1.'
    if any(modulus % candidate == 0 for candidate in range(2, math.isqrt(modulus) + 1)):
        raise ShareError('Use a prime modulus for this finite-field example.')
    product = (a * b) % modulus
    return str(product), (f'({a} × {b}) mod {modulus} = {product}\n'
                          'Prime-field operations are used in elliptic curve point arithmetic.')
