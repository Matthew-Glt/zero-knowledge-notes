#!/usr/bin/env python3
"""Setup script — creates the initial admin user.

Usage:
    python setup.py
    python setup.py --password "your-secure-password"

This script:
1. Initializes the database
2. Generates auth_salt, enc_salt, and a wrapped encryption key
3. Derives the auth proof (SHA-256(password + auth_salt))
4. Hashes it with Argon2id
5. Creates the admin user in the database
"""

import os
import sys
import argparse
import getpass
import hashlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from config import Config
from models import init_db, get_connection
from crypto_utils import generate_salt, hash_auth_proof, compute_auth_proof
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.keywrap import aes_key_wrap as aes_wrap
from cryptography.hazmat.backends import default_backend


PBKDF2_ITERATIONS = 600000


def generate_wrapped_key(password: str, enc_salt: str) -> str:
    """Generate a wrapped encryption key using the user's password.

    Derives a PBKDF2 key from the password + enc_salt (matching the browser),
    generates a random AES-256 encryption key, wraps it with the derived key.

    Returns (wrapped_key_hex).
    """
    # Derive a key from the user's password using PBKDF2 (matching browser params)
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=bytes.fromhex(enc_salt),
        iterations=PBKDF2_ITERATIONS,
        backend=default_backend()
    )
    derived_key = kdf.derive(password.encode('utf-8'))

    # Generate the actual encryption key
    encryption_key = os.urandom(32)

    # Wrap the encryption key with the derived key
    wrapped = aes_wrap(derived_key, encryption_key)

    return wrapped.hex()


def main():
    parser = argparse.ArgumentParser(description='Setup the Notes app admin user')
    parser.add_argument('--password', help='Password for the admin user (will prompt if not provided)')
    parser.add_argument('--db', default=Config.DATABASE, help='Database path')
    args = parser.parse_args()

    password = args.password
    if not password:
        password = getpass.getpass('Enter admin password: ')
        confirm = getpass.getpass('Confirm password: ')
        if password != confirm:
            print('Error: Passwords do not match.', file=sys.stderr)
            sys.exit(1)

    if len(password) < 4:
        print('Error: Password must be at least 4 characters.', file=sys.stderr)
        sys.exit(1)

    # Initialize database
    print(f'Initializing database at {args.db}...')
    init_db(args.db)

    # Check if user already exists
    conn = get_connection(args.db)
    cur = conn.execute('SELECT COUNT(*) as cnt FROM user')
    row = cur.fetchone()
    if row['cnt'] > 0:
        print('Error: Admin user already exists. Delete the database to reset.', file=sys.stderr)
        conn.close()
        sys.exit(1)

    # Generate salts
    auth_salt = generate_salt()
    enc_salt = generate_salt(16)

    # Compute auth proof: SHA-256(password + auth_salt) — as the browser would
    auth_proof = compute_auth_proof(password, auth_salt)

    # Hash with Argon2id
    auth_hash = hash_auth_proof(auth_proof)

    # Generate wrapped encryption key using the actual user password
    wrapped_key = generate_wrapped_key(password, enc_salt)

    # Create user
    conn.execute(
        'INSERT INTO user (username, auth_hash, auth_salt, enc_salt, wrapped_key) '
        'VALUES (?, ?, ?, ?, ?)',
        ('admin', auth_hash, auth_salt, enc_salt, wrapped_key)
    )
    conn.commit()
    conn.close()

    print('✓ Admin user created successfully.')
    print(f'  Auth salt:  {auth_salt[:16]}...')
    print(f'  Enc salt:   {enc_salt}')
    print('  Wrapped key: generated with password-derived key')
    print()
    print('You can now start the app: python app.py')
    print('Login with the password you provided.')


if __name__ == '__main__':
    main()
