FROM python:3.11-slim

# System dependencies for cryptography/argon2 native builds
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    libffi-dev \
    libssl-dev \
    pkg-config \
  && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install Python deps first (layer caching)
COPY backend/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application
COPY backend/ ./backend/
COPY frontend/ ./frontend/

# Create data directory and set ownership
RUN mkdir -p backend/data

# Defaults
ENV PORT=8000 \
    FLASK_SECRET_KEY=change-me-in-production \
    NOTES_HTTPS=1

EXPOSE 8000

# Serve with Gunicorn (production)
CMD ["gunicorn", "--bind", "0.0.0.0:8000", "--workers", "4", "--threads", "2", "--timeout", "60", "backend.app:app"]
