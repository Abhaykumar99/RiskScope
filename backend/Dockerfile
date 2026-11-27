# RiskScope backend image — FastAPI API + Celery worker/beat (same image)
# Pinned base: python:3.12-slim (ARCHITECTURE §2.4: Python 3.12).
# Exact digest to be recorded in the release notes at tag time
# (ARCHITECTURE §11.2); the tag pin here is the reproducible floor.
FROM python:3.12-slim AS base

# No .pyc files, unbuffered logs (structured JSON logs go to stdout),
# no pip cache (keeps the image small).
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# System deps:
#   git    — cloning public/authorised repositories (worker, ARCH §8.1 step 4)
#   libpq-dev + gcc — build-time only, to compile psycopg if
#            requirements.txt pins psycopg (C extension) rather than
#            psycopg[binary]; purged again below, libpq5 kept for runtime.
#   curl is intentionally NOT installed; the api healthcheck uses Python.
RUN apt-get update \
    && apt-get install -y --no-install-recommends git libpq-dev gcc \
    && rm -rf /var/lib/apt/lists/*

# Install Python deps first (layer cache: code changes don't reinstall).
# requirements.txt is owned by the backend worker; it must pin
# fastapi, uvicorn, sqlalchemy, pydantic, alembic, celery, redis,
# psycopg[binary] (or psycopg), argon2-cffi, python-jose/cryptography, etc.
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt \
    && apt-get update \
    && apt-get purge -y --auto-remove gcc libpq-dev \
    && apt-get install -y --no-install-recommends libpq5 \
    && rm -rf /var/lib/apt/lists/*

# Application code (layout per ARCHITECTURE §4.1 — owned by the backend
# worker; these paths MUST exist by the time the image is built):
#   app/          FastAPI package (main.py, config.py, routers, ...)
#   alembic/      migrations; alembic.ini at the package root
#   docker-entrypoint.sh  runs `alembic upgrade head` (api only) then execs CMD
COPY app ./app
COPY alembic ./alembic
COPY alembic.ini ./alembic.ini
COPY docker-entrypoint.sh ./docker-entrypoint.sh
RUN chmod +x ./docker-entrypoint.sh

# Gitleaks (pinned 8.24.3, Phase 2): the binary is downloaded from the
# official GitHub release and verified by its SHA-256 before install.
# Semgrep comes from requirements.txt (pip, pinned 1.187.0). OSV needs no
# binary (HTTPS API). Scanner versions are recorded per scan in
# scans.scanner_versions.
ARG GITLEAKS_VERSION=8.24.3
# SHA-256 of gitleaks_8.24.3_linux_x64.tar.gz, computed 2026-11-26 from the
# release asset downloaded from github.com/gitleaks/gitleaks/releases.
ARG GITLEAKS_SHA256=9991e0b2903da4c8f6122b5c3186448b927a5da4deef1fe45271c3793f4ee29c
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl ca-certificates \
    && curl -fsSL -o /tmp/gitleaks.tar.gz \
       "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" \
    && echo "${GITLEAKS_SHA256}  /tmp/gitleaks.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/gitleaks.tar.gz -C /usr/local/bin gitleaks \
    && rm /tmp/gitleaks.tar.gz \
    && apt-get purge -y --auto-remove curl \
    && rm -rf /var/lib/apt/lists/* \
    && gitleaks version

# Vendored scanner data (Semgrep rules + Gitleaks fallback binary path):
# tools/ holds the gitleaks binary for local (non-Docker) runs; the Docker
# image uses /usr/local/bin/gitleaks via PATH.
COPY tools ./tools
RUN useradd --create-home --uid 10001 --user-group appuser \
    && mkdir -p /data \
    && chown -R appuser:appuser /app /data
USER appuser

# NOTE — scanners are Phase 2, NOT installed here (ARCHITECTURE §2.3,
# ROADMAP §5): Semgrep, Gitleaks and OSV Scanner are added to the worker
# image in Phase 2. A Phase 1 scan creates a queued scan record only
# (ROADMAP §4.2) and must never claim scanner output exists.

EXPOSE 8000

ENTRYPOINT ["/app/docker-entrypoint.sh"]
# Default CMD is the API; worker/beat override `command:` in Compose.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
