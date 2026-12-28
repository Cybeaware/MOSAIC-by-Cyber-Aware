FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

WORKDIR /app

# PostgreSQL client is used only by the one-shot migration/provisioning service.
RUN apt-get update \
    && apt-get install -y --no-install-recommends postgresql-client ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt ./requirements.txt
RUN pip install --no-cache-dir --disable-pip-version-check -r requirements.txt

COPY app ./app
COPY alembic ./alembic
COPY alembic.ini ./alembic.ini
COPY sql ./sql
COPY README-API.md ./README-API.md

RUN mkdir -p /app/app/storage/evidence-v1 \
    && groupadd --system mosaic \
    && useradd --system --gid mosaic --home-dir /app --no-create-home mosaic \
    && chown -R mosaic:mosaic /app

USER mosaic

EXPOSE 8000

# Migrations are performed by the one-shot compose "migrate" service.
CMD ["uvicorn", "app.postgres_main:app", "--host", "0.0.0.0", "--port", "8000"]
