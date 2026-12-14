FROM python:3.12-slim

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY pyproject.toml ./
RUN pip install --no-cache-dir .

COPY alembic.ini ./
COPY alembic ./alembic
COPY flaw ./flaw
COPY scripts ./scripts

RUN useradd -m -u 10001 flaw && mkdir -p /data/evidence /data/state && chown -R flaw:flaw /data /app
USER flaw

EXPOSE 8000
CMD ["sh", "-c", "alembic upgrade head && uvicorn flaw.main:app --host 0.0.0.0 --port 8000"]
