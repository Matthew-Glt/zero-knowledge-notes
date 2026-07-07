"""Cryptographic utilities for the Notes app server.

Server-side crypto is minimal — just Argon2id password hashing,
AES key wrapping support, and Fernet encryption for the TOTP secret.
"""

import os
import hashlib
import hmac
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError, InvalidHashError
from cryptography.fernet import Fernet


ph = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
)


def generate_salt(length=16):
    """Generate a random salt."""
    return os.urandom(length).hex()


def hash_auth_proof(auth_proof_hex: str) -> str:
    """Hash the client's auth proof using Argon2id.

    The client sends SHA-256(password + auth_salt) as the auth proof.
    The server hashes this with Argon2id before storing.
    """
    return ph.hash(auth_proof_hex)


def verify_auth_proof(stored_hash: str, auth_proof_hex: str) -> bool:
    """Verify an auth proof against the stored Argon2id hash."""
    try:
        return ph.verify(stored_hash, auth_proof_hex)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def generate_session_token(length=64):
    """Generate a cryptographically random session token."""
    return os.urandom(length).hex()


def get_fernet() -> Fernet | None:
    """Get a Fernet instance from the FERNET_KEY env var."""
    key = os.environ.get('FERNET_KEY')
    if key:
        return Fernet(key.encode())
    return None


def encrypt_totp_secret(secret: str) -> str | None:
    """Encrypt TOTP secret using Fernet."""
    f = get_fernet()
    if f is None:
        return None
    return f.encrypt(secret.encode()).decode()


def decrypt_totp_secret(encrypted: str) -> str | None:
    """Decrypt TOTP secret using Fernet."""
    f = get_fernet()
    if f is None:
        return None
    try:
        return f.decrypt(encrypted.encode()).decode()
    except Exception:
        return None


def compute_auth_proof(password: str, auth_salt: str) -> str:
    """Compute SHA-256(password + auth_salt) — done on the client normally."""
    return hashlib.sha256((password + auth_salt).encode()).hexdigest()
