"""Authentication middleware for the Notes app.

Handles session token creation, validation, and expiry checking.
"""

import uuid
from datetime import datetime, timedelta, timezone
from functools import wraps
from flask import request, jsonify, g

from crypto_utils import generate_session_token
from models import get_db


def create_session(user_id: int, db) -> str:
    """Create a new session for the given user.

    Returns the session token string.
    """
    token = generate_session_token()
    now = datetime.now(timezone.utc)
    expires = (now + timedelta(hours=24)).isoformat()

    db.execute(
        'INSERT INTO sessions (id, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)',
        (token, user_id, now.isoformat(), expires)
    )
    db.commit()
    return token


def validate_session(token: str, db) -> int | None:
    """Validate a session token. Returns user_id or None."""
    if not token:
        return None

    cur = db.execute(
        'SELECT user_id, expires_at FROM sessions WHERE id = ?',
        (token,)
    )
    row = cur.fetchone()
    if row is None:
        return None

    user_id, expires_at = row['user_id'], row['expires_at']
    try:
        expires = datetime.fromisoformat(expires_at)
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        if datetime.now(timezone.utc) > expires:
            # Session expired
            db.execute('DELETE FROM sessions WHERE id = ?', (token,))
            db.commit()
            return None
    except ValueError:
        return None

    return user_id


def destroy_session(token: str, db):
    """Destroy a session."""
    if token:
        db.execute('DELETE FROM sessions WHERE id = ?', (token,))
        db.commit()


def clean_expired_sessions(db):
    """Remove all expired sessions."""
    now = datetime.now(timezone.utc).isoformat()
    db.execute('DELETE FROM sessions WHERE expires_at < ?', (now,))
    db.commit()


def require_session(f):
    """Decorator: require a valid session. Injects user_id into kwargs."""

    @wraps(f)
    def decorated_function(*args, **kwargs):
        token = request.cookies.get('session_token')
        db = get_db()
        user_id = validate_session(token, db)
        if user_id is None:
            return jsonify({'error': 'not authenticated'}), 401

        kwargs['user_id'] = user_id
        return f(*args, **kwargs)

    return decorated_function
