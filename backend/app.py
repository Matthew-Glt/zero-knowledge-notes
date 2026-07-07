"""Flask application for the Notes app.

Zero-knowledge, encrypted notes webapp.
All note content is encrypted client-side — server stores only ciphertext.
"""

import os
import sys
import json
import sqlite3
from datetime import datetime, timezone
from functools import wraps
from flask import (
    Flask, request, jsonify, g, send_from_directory, make_response
)
import pyotp
import hashlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from config import Config
from models import init_db, get_db, close_db
from auth import create_session, validate_session, destroy_session, clean_expired_sessions, require_session
from crypto_utils import (
    generate_salt, hash_auth_proof, verify_auth_proof,
    compute_auth_proof, encrypt_totp_secret, decrypt_totp_secret
)
from ip_blocker import (
    ip_block_middleware, get_client_ip, record_failed_auth,
    record_unauthorized_probe, ban_ip, fail_counter
)

app = Flask(__name__, static_folder=Config.STATIC_DIR, static_url_path='')
app.config['SECRET_KEY'] = Config.SECRET_KEY


# ---------------------------------------------------------------------------
# Database connection
# ---------------------------------------------------------------------------

@app.teardown_appcontext
def teardown_db(exception):
    close_db(exception)


# ---------------------------------------------------------------------------
# IP blocking middleware
# ---------------------------------------------------------------------------

@app.before_request
def before_request():
    ip_block_middleware()


# ---------------------------------------------------------------------------
# Auth endpoints
# ---------------------------------------------------------------------------

@app.route('/api/auth/salt', methods=['GET'])
def get_auth_salt():
    """Return the auth salt and enc salt for the admin user."""
    db = get_db()
    cur = db.execute('SELECT auth_salt, enc_salt FROM user LIMIT 1')
    row = cur.fetchone()
    if not row:
        return jsonify({'error': 'no user configured'}), 500

    resp = make_response(jsonify({
        'auth_salt': row['auth_salt'],
        'enc_salt': row['enc_salt'],
    }))
    resp.headers['Cache-Control'] = 'no-cache, no-store, must-revalidate'
    resp.headers['Pragma'] = 'no-cache'
    resp.headers['Expires'] = '0'
    return resp


@app.route('/api/auth/login', methods=['POST'])
def login():
    """Authenticate with auth proof."""
    data = request.get_json(silent=True)
    if not data or 'auth_proof' not in data:
        return jsonify({'error': 'auth_proof required'}), 400

    auth_proof = data['auth_proof']
    ip = get_client_ip()
    db = get_db()

    # Check if IP is banned
    cur = db.execute('SELECT reason, expires_at FROM banned_ips WHERE ip = ?', (ip,))
    ban = cur.fetchone()
    if ban:
        return jsonify({'error': 'IP banned', 'reason': ban['reason']}), 403

    # Look up user
    cur = db.execute('SELECT id, auth_hash, enc_salt, wrapped_key, totp_enabled FROM user LIMIT 1')
    row = cur.fetchone()
    if not row:
        return jsonify({'error': 'no user configured'}), 500

    user_id, auth_hash, enc_salt, wrapped_key, totp_enabled = row

    # Verify auth proof
    is_valid = verify_auth_proof(auth_hash, auth_proof)
    print(f'[DEBUG] auth_proof_received={auth_proof[:30]}... valid={is_valid}', flush=True)
    if not is_valid:
        record_failed_auth(ip)
        return jsonify({'error': 'Invalid password'}), 401

    # Check TOTP if enabled
    totp_code = data.get('totp_code')
    backup_code = data.get('backup_code')

    if totp_enabled:
        if not totp_code and not backup_code:
            return jsonify({'error': 'TOTP code required', 'mfa_required': True}), 401

        cur = db.execute('SELECT totp_secret FROM user WHERE id = ?', (user_id,))
        user_row = cur.fetchone()
        if not user_row or not user_row['totp_secret']:
            return jsonify({'error': 'TOTP not configured'}), 500

        totp_secret = decrypt_totp_secret(user_row['totp_secret'])
        totp = pyotp.TOTP(totp_secret)

        verified = False
        if totp_code:
            verified = totp.verify(totp_code)
        elif backup_code:
            # Check backup codes
            import argon2
            hasher = argon2.PasswordHasher()
            cur = db.execute('SELECT code_hash, used FROM backup_codes WHERE user_id = ?', (user_id,))
            for code_row in cur.fetchall():
                try:
                    if hasher.verify(code_row['code_hash'], backup_code):
                        verified = True
                        if not code_row['used']:
                            db.execute('UPDATE backup_codes SET used = 1 WHERE code_hash = ?', (code_row['code_hash'],))
                            db.commit()
                        break
                except Exception:
                    continue

        if not verified:
            record_failed_auth(ip)
            return jsonify({'error': 'Invalid authenticator code'}), 401

    # Clear failed attempts on successful login (in-memory per worker)
    fail_counter.clear(ip)

    # Create session
    token = create_session(user_id, db)

    # Build response
    resp = jsonify({
        'wrapped_key': wrapped_key,
        'enc_salt': enc_salt,
        'totp_enabled': bool(totp_enabled),
    })
    resp.set_cookie(
        'session_token',
        token,
        httponly=True,
        secure=Config.is_https,
        samesite='Lax',
        max_age=86400,
        path='/',
    )
    return resp


@app.route('/api/auth/logout', methods=['POST'])
@require_session
def logout(user_id):
    """Logout — destroy the session."""
    token = request.cookies.get('session_token')
    if token:
        destroy_session(token, get_db())
    resp = jsonify({'ok': True})
    resp.delete_cookie('session_token', path='/')
    return resp


@app.route('/api/auth/status', methods=['GET'])
def auth_status():
    """Check if the user is currently authenticated."""
    token = request.cookies.get('session_token')
    db = get_db()
    user_id = validate_session(token, db)

    if user_id is None:
        return jsonify({'authenticated': False}), 401

    cur = db.execute('SELECT totp_enabled FROM user WHERE id = ?', (user_id,))
    row = cur.fetchone()
    return jsonify({
        'authenticated': True,
        'totp_enabled': bool(row['totp_enabled']) if row else False,
    })


# ---------------------------------------------------------------------------
# Notes endpoints
# ---------------------------------------------------------------------------

@app.route('/api/notes', methods=['GET'])
@require_session
def list_notes(user_id):
    """List all notes for the current user (ciphertext metadata only)."""
    db = get_db()
    cur = db.execute(
        'SELECT id, encrypted_data, iv, auth_tag, created_at, updated_at '
        'FROM notes WHERE user_id = ? ORDER BY updated_at DESC',
        (user_id,),
    )
    notes = []
    for row in cur.fetchall():
        blob = row['encrypted_data']
        if isinstance(blob, memoryview):
            blob = bytes(blob)
        notes.append({
            'id': row['id'],
            'ciphertext': blob.hex(),
            'iv': row['iv'],
            'auth_tag': row['auth_tag'],
            'created_at': row['created_at'],
            'updated_at': row['updated_at'],
        })
    return jsonify({'notes': notes})


@app.route('/api/notes', methods=['POST'])
@require_session
def create_note(user_id):
    """Create a new note from client-encrypted fields."""
    data = request.get_json(silent=True)
    if not data:
        return jsonify({'error': 'request body required'}), 400

    ciphertext_hex = data.get('ciphertext')
    iv = data.get('iv')
    auth_tag = data.get('auth_tag')
    if not ciphertext_hex or not iv or not auth_tag:
        return jsonify({'error': 'ciphertext, iv, and auth_tag required'}), 400

    try:
        encrypted_data = bytes.fromhex(ciphertext_hex)
    except ValueError:
        return jsonify({'error': 'ciphertext must be hex-encoded'}), 400

    now = datetime.now(timezone.utc).isoformat()
    db = get_db()
    cur = db.execute(
        'INSERT INTO notes (encrypted_data, iv, auth_tag, created_at, updated_at, user_id) '
        'VALUES (?, ?, ?, ?, ?, ?)',
        (encrypted_data, iv, auth_tag, now, now, user_id),
    )
    db.commit()
    note_id = cur.lastrowid
    return jsonify({'id': note_id, 'created_at': now, 'updated_at': now}), 201


@app.route('/api/notes/<int:note_id>', methods=['GET'])
@require_session
def get_note(note_id, user_id):
    """Get a single note (ciphertext only)."""
    db = get_db()
    cur = db.execute(
        'SELECT id, title, encrypted_data, iv, auth_tag, created_at, updated_at '
        'FROM notes WHERE id = ? AND user_id = ?',
        (note_id, user_id)
    )
    row = cur.fetchone()
    if not row:
        return jsonify({'error': 'note not found'}), 404

    r = dict(row)
    # Reconstruct the ciphertext blob the browser expects: iv || encrypted || tag
    r['ciphertext'] = r.pop('iv') + r.pop('encrypted_data').hex() + r.pop('auth_tag')
    return jsonify(r)


@app.route('/api/notes/<int:note_id>', methods=['PUT'])
@require_session
def update_note(note_id, user_id):
    """Update a note."""
    data = request.get_json(silent=True)
    if not data:
        return jsonify({'error': 'request body required'}), 400

    db = get_db()
    cur = db.execute('SELECT id FROM notes WHERE id = ? AND user_id = ?', (note_id, user_id))
    if not cur.fetchone():
        return jsonify({'error': 'note not found'}), 404

    fields = []
    values = []

    if 'ciphertext' in data and 'iv' in data and 'auth_tag' in data:
        try:
            encrypted_data = bytes.fromhex(data['ciphertext'])
        except ValueError:
            return jsonify({'error': 'ciphertext must be hex-encoded'}), 400
        fields.extend(['encrypted_data = ?', 'iv = ?', 'auth_tag = ?'])
        values.extend([encrypted_data, data['iv'], data['auth_tag']])
    elif 'ciphertext' in data:
        ciphertext_hex = data['ciphertext']
        try:
            raw = bytes.fromhex(ciphertext_hex)
        except ValueError:
            return jsonify({'error': 'ciphertext must be hex-encoded'}), 400
        if len(raw) < 17:
            return jsonify({'error': 'ciphertext too short'}), 400
        fields.extend(['iv = ?', 'auth_tag = ?', 'encrypted_data = ?'])
        values.extend([raw[:12].hex(), raw[-16:].hex(), raw[12:-16]])

    fields.append('updated_at = ?')
    values.append(datetime.now(timezone.utc).isoformat())
    values.append(note_id)

    db.execute(f'UPDATE notes SET {", ".join(fields)} WHERE id = ?', values)
    db.commit()
    return jsonify({'ok': True, 'updated_at': values[-2]})


@app.route('/api/notes/<int:note_id>', methods=['DELETE'])
@require_session
def delete_note(note_id, user_id):
    """Delete a note."""
    db = get_db()
    cur = db.execute('DELETE FROM notes WHERE id = ? AND user_id = ?', (note_id, user_id))
    db.commit()
    if cur.rowcount == 0:
        return jsonify({'error': 'note not found'}), 404
    return jsonify({'ok': True})


# ---------------------------------------------------------------------------
# TOTP endpoints
# ---------------------------------------------------------------------------

@app.route('/api/totp/setup', methods=['POST'])
@require_session
def totp_setup(user_id):
    """Generate a new TOTP secret and return provisioning info."""
    if not Config.FERNET_KEY:
        return jsonify({'error': 'FERNET_KEY not set in container .env (required for 2FA)'}), 500

    totp_secret = pyotp.random_base32()
    encrypted_secret = encrypt_totp_secret(totp_secret)
    if not encrypted_secret:
        return jsonify({'error': 'FERNET_KEY is invalid — regenerate with scripts/generate-secrets.py'}), 500

    db = get_db()
    cur = db.execute('SELECT username FROM user WHERE id = ?', (user_id,))
    row = cur.fetchone()
    username = row['username'] if row else 'admin'

    totp = pyotp.TOTP(totp_secret)
    otp_auth_url = totp.provisioning_uri(name=username, issuer_name='Notes')

    qr_b64 = None
    try:
        import io
        import base64
        import qrcode

        qr = qrcode.make(otp_auth_url)
        buf = io.BytesIO()
        qr.save(buf, format='PNG')
        qr_b64 = base64.b64encode(buf.getvalue()).decode()
    except Exception as exc:
        current_app.logger.warning('QR generation failed: %s', exc)

    db.execute('UPDATE user SET totp_secret = ? WHERE id = ?', (encrypted_secret, user_id))
    db.commit()

    payload = {
        'secret': totp_secret,
        'uri': otp_auth_url,
        'otp_auth_url': otp_auth_url,
    }
    if qr_b64:
        payload['qr_code_png'] = f'data:image/png;base64,{qr_b64}'
    return jsonify(payload)


@app.route('/api/totp/verify', methods=['POST'])
def totp_verify():
    """Verify a TOTP code and enable TOTP for the user.

    No session required — the TOTP secret was stored during setup
    for the single app user."""
    data = request.get_json(silent=True)
    if not data or 'totp_code' not in data:
        return jsonify({'error': 'totp_code required'}), 400

    db = get_db()
    cur = db.execute('SELECT id, totp_secret FROM user LIMIT 1')
    row = cur.fetchone()
    if not row or not row['totp_secret']:
        return jsonify({'error': 'no TOTP secret configured — run setup first'}), 400
    user_id = row['id']

    totp_secret = decrypt_totp_secret(row['totp_secret'])
    totp = pyotp.TOTP(totp_secret)

    if not totp.verify(data['totp_code']):
        return jsonify({'error': 'Invalid code'}), 401

    db.execute('UPDATE user SET totp_enabled = 1 WHERE id = ?', (user_id,))
    db.commit()
    return jsonify({'ok': True, 'backup_codes': []})


@app.route('/api/totp/disable', methods=['POST'])
def totp_disable():
    """Disable TOTP for the user."""
    db = get_db()
    db.execute('UPDATE user SET totp_enabled = 0, totp_secret = NULL')
    db.commit()
    return jsonify({'ok': True})


@app.route('/api/totp/status', methods=['GET'])
@require_session
def totp_status(user_id):
    """Check TOTP status."""
    db = get_db()
    cur = db.execute('SELECT totp_enabled FROM user WHERE id = ?', (user_id,))
    row = cur.fetchone()
    return jsonify({'totp_enabled': bool(row['totp_enabled']) if row else False})


# ---------------------------------------------------------------------------
# Setup wizard endpoint (first-run admin creation)
# ---------------------------------------------------------------------------

@app.route('/api/health', methods=['GET'])
def api_health():
    """JSON health check for reverse-proxy debugging."""
    return jsonify({'ok': True, 'service': 'notes'})


@app.route('/setup', methods=['POST'])
@app.route('/api/setup', methods=['POST'])
def setup_wizard():
    """Create the first admin user. Only works if no user exists yet."""
    data = request.get_json(silent=True)
    if not data or 'password' not in data:
        return jsonify({'error': 'password required'}), 400

    password = data['password']
    if len(password) < 4:
        return jsonify({'error': 'password must be at least 4 characters'}), 400

    db = get_db()
    cur = db.execute('SELECT COUNT(*) as cnt FROM user')
    if cur.fetchone()['cnt'] > 0:
        return jsonify({'error': 'admin user already exists'}), 400

    auth_salt = generate_salt()
    enc_salt = generate_salt(16)
    auth_proof = compute_auth_proof(password, auth_salt)
    auth_hash = hash_auth_proof(auth_proof)

    import os
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.keywrap import aes_key_wrap as aes_wrap
    from cryptography.hazmat.backends import default_backend

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(), length=32,
        salt=bytes.fromhex(enc_salt), iterations=600000,
        backend=default_backend()
    )
    derived_key = kdf.derive(password.encode('utf-8'))
    wrapped = aes_wrap(derived_key, os.urandom(32))
    wrapped_key = wrapped.hex()

    db.execute(
        'INSERT INTO user (username, auth_hash, auth_salt, enc_salt, wrapped_key) '
        'VALUES (?, ?, ?, ?, ?)',
        ('admin', auth_hash, auth_salt, enc_salt, wrapped_key)
    )
    db.commit()
    return jsonify({'ok': True}), 201


# ---------------------------------------------------------------------------
# Error handlers
# ---------------------------------------------------------------------------

@app.errorhandler(404)
def not_found(e):
    if request.path.startswith('/api/'):
        ip = get_client_ip()
        record_unauthorized_probe(ip)
        return jsonify({'error': 'not authenticated'}), 401
    return send_from_directory(Config.STATIC_DIR, 'index.html')


@app.errorhandler(405)
def method_not_allowed(e):
    if request.path.startswith('/api/'):
        return jsonify({'error': 'method not allowed'}), 405
    return send_from_directory(Config.STATIC_DIR, 'index.html')


@app.errorhandler(500)
def internal_error(e):
    if request.path.startswith('/api/'):
        current_app.logger.exception('API error: %s', e)
        return jsonify({'error': 'server error — check container logs (docker compose logs notes)'}), 500
    return 'Internal Server Error', 500


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

port = int(os.environ.get('PORT', 8000))

_url_prefix = os.environ.get('NOTES_URL_PREFIX', '').rstrip('/')
if _url_prefix:

    class _NotesPrefixMiddleware:
        """Strip NOTES_URL_PREFIX from PATH_INFO when behind a subpath proxy."""

        def __init__(self, wsgi_app, prefix):
            self.wsgi_app = wsgi_app
            self.prefix = prefix

        def __call__(self, environ, start_response):
            path = environ.get('PATH_INFO', '') or '/'
            if path == self.prefix or path.startswith(self.prefix + '/'):
                stripped = path[len(self.prefix):] or '/'
                environ['PATH_INFO'] = stripped
            environ['SCRIPT_NAME'] = self.prefix
            return self.wsgi_app(environ, start_response)

    app.wsgi_app = _NotesPrefixMiddleware(app.wsgi_app, _url_prefix)

if __name__ == '__main__':
    print(f'Initializing database at {Config.DATABASE}...')
    init_db(Config.DATABASE)

    conn = sqlite3.connect(Config.DATABASE)
    conn.row_factory = sqlite3.Row
    cur = conn.execute('SELECT COUNT(*) as cnt FROM user')
    user_count = cur.fetchone()['cnt']
    conn.close()

    if user_count == 0:
        print('No admin user configured. Run: python setup.py')
        print('  python setup.py')
    else:
        print('Admin user found. Starting dev server...')

    app.run(host='127.0.0.1', port=port, debug=False)
