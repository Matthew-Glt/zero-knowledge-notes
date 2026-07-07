"""Configuration for the Notes app."""

import os
import base64

class Config:
    SECRET_KEY = os.environ.get('FLASK_SECRET_KEY', 'change-me-in-production')
    FERNET_KEY = os.environ.get('FERNET_KEY', None)
    DATABASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'data', 'notes.db')

    @classmethod
    def is_https(cls):
        return os.environ.get('NOTES_HTTPS', '') == '1'

    # Argon2id parameters
    ARGON2_TIME_COST = 3
    ARGON2_MEMORY_COST = 65536  # 64 MB
    ARGON2_PARALLELISM = 4

    # Session TTL (24 hours)
    SESSION_TTL_HOURS = 24

    # Rate limiting / IP blocking
    FAIL_THRESHOLD_TEMP = 3     # triggers 5-min ban
    FAIL_THRESHOLD_LONG = 10    # triggers 1-hour ban
    PROBE_THRESHOLD_TEMP = 3
    PROBE_THRESHOLD_LONG = 10
    TOTAL_EVENTS_PERMANENT = 50

    BAN_TEMP_MINUTES = 5
    BAN_LONG_HOURS = 1

    # Paths
    STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'frontend')
    DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'data')
