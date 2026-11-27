#!/bin/sh
# RiskScope container entrypoint (api / worker / beat — same image).
# Runs `alembic upgrade head` before the API starts (DATABASE.md §8:
# migrations run before the API container starts serving traffic), then
# execs the container CMD. Idempotent: `alembic upgrade head` is a no-op
# when the schema is already at head, so restarts are safe.
#
# Only the api service sets RUN_MIGRATIONS=1 (see docker-compose.yml);
# worker/beat skip migrations and go straight to their Celery command.
# This avoids three containers racing the same migration.
set -eu

if [ "${RUN_MIGRATIONS:-0}" = "1" ]; then
    if [ ! -f /app/alembic.ini ]; then
        echo "ERROR: /app/alembic.ini not found — backend worker has not created the Alembic setup yet; refusing to start." >&2
        exit 1
    fi
    echo "Applying database migrations (alembic upgrade head)..."
    # Retry briefly: the DB healthcheck should already have passed via
    # depends_on, but a cold Postgres can still refuse the first connect.
    attempt=1
    until alembic upgrade head; do
        if [ "$attempt" -ge 5 ]; then
            echo "ERROR: alembic upgrade head failed after 5 attempts." >&2
            exit 1
        fi
        echo "Migration attempt $attempt failed; retrying in 5s..." >&2
        attempt=$((attempt + 1))
        sleep 5
    done
    echo "Migrations applied."
fi

exec "$@"
