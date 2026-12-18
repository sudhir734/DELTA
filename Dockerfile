FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    API_HOST=0.0.0.0 \
    PORT=8080 \
    DATABASE_PATH=/app/data/delta.sqlite3 \
    REPORTS_DIR=/tmp/delta_reports

WORKDIR /app

# Install strictly runtime dependencies (excludes test/lint dev tooling)
COPY requirements-prod.txt ./
RUN pip install --upgrade pip && pip install -r requirements-prod.txt

# Copy only runtime application and DB migration/backup modules
COPY backend ./backend
COPY bot ./bot
COPY core ./core
COPY database ./database
COPY integrations ./integrations
COPY tools/migrate_sqlite_to_postgres.py ./tools/migrate_sqlite_to_postgres.py
COPY tools/backup_sqlite.py ./tools/backup_sqlite.py

RUN addgroup --system delta && adduser --system --ingroup delta delta \
    && mkdir -p /app/data /app/backups /tmp/delta_reports \
    && chown -R delta:delta /app /tmp/delta_reports

USER delta

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import os, urllib.request; p = os.environ.get('PORT', '8080'); urllib.request.urlopen(f'http://127.0.0.1:{p}/health', timeout=3)" || exit 1

# Dynamically bind 0.0.0.0:$PORT injected by Google Cloud Run while preserving app factory startup.
CMD ["sh", "-c", "exec uvicorn backend.app:create_app --factory --host 0.0.0.0 --port ${PORT:-8080} --workers 1 --proxy-headers --forwarded-allow-ips='*' --timeout-graceful-shutdown 15"]
