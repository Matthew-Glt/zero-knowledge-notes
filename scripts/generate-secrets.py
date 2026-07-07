#!/usr/bin/env python3
"""Generate values for Notes .env — run once, paste into .env on the NAS."""
import secrets

try:
    from cryptography.fernet import Fernet
except ImportError:
    print("Install cryptography first: pip install cryptography")
    raise SystemExit(1)

print("# Copy everything below into .env next to docker-compose.yaml")
print("# chmod 600 .env")
print()
print(f"FLASK_SECRET_KEY={secrets.token_hex(32)}")
print(f"FERNET_KEY={Fernet.generate_key().decode()}")
print("NOTES_HTTPS=1")
print("PORT=8000")
print()
print("# Host port is set in docker-compose.yaml: 127.0.0.1:4861 -> container 8000")
print("# Admin login password is NOT here — set with:")
print('#   sudo docker compose run --rm notes python backend/setup.py --password "your-password"')