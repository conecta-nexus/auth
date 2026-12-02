#!/usr/bin/env bash
set -e

# Generate RSA 2048-bit key pair if neither JWT_PRIVATE_KEY nor key files are present
if [ -z "${JWT_PRIVATE_KEY:-}" ] && [ ! -f "certs/jwt_private.pem" ]; then
    echo "[auth-entrypoint] No RSA keys found in environment or certs/. Auto-generating..."
    mkdir -p certs
    python scripts/generate_keys.py --output-dir certs
fi

# Run database migrations with bounded retries
echo "[auth-entrypoint] Applying Alembic database migrations..."
attempt=1
until alembic upgrade head; do
    if [ "$attempt" -ge 3 ]; then
        echo "[auth-entrypoint] ERROR: Alembic migrations failed after $attempt attempts." >&2
        exit 1
    fi
    echo "[auth-entrypoint] Migration attempt $attempt failed; retrying in 2s..." >&2
    attempt=$((attempt + 1))
    sleep 2
done
echo "[auth-entrypoint] Database migrations applied successfully."

exec "$@"
