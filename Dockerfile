FROM python:3.14-slim AS builder

# Needed to compile mysqlclient, which has no Linux wheels:
RUN apt-get update \
    && apt-get install -y --no-install-recommends gcc default-libmysqlclient-dev pkg-config \
    && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir pdm

WORKDIR /app
COPY pyproject.toml pdm.lock README.md ./
RUN pdm config python.use_venv true && pdm sync --prod -G production --no-editable


FROM python:3.14-slim

# The SSH client is for RADIUS_RESTART_COMMAND, and eapoltest is for the test page:
RUN apt-get update \
    && apt-get install -y --no-install-recommends eapoltest libmariadb3 openssh-client \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 1000 --create-home portal \
    && install -d -o portal -g portal /data

WORKDIR /app
COPY --from=builder /app/.venv .venv
COPY manage.py ./
COPY capital capital
COPY portal portal
COPY static static

ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    DJANGO_DB_PATH=/data/db.sqlite3

# The secret key isn't used by collectstatic, but the settings need one:
RUN DJANGO_SECRET_KEY=build python manage.py collectstatic --noinput

USER portal
VOLUME /data
EXPOSE 8000

# Only migrates the portal's own database, never the FreeRADIUS one:
CMD ["sh", "-c", "python manage.py migrate --noinput && exec gunicorn capital.wsgi --bind 0.0.0.0:8000 --workers 2 --access-logfile -"]
