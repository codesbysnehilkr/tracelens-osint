FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    TRACELENS_DATA_DIR=/app/data

# Open-source Linux OSINT / network utilities
RUN apt-get update && apt-get install -y --no-install-recommends \
      whois \
      openssl \
      dnsutils \
      ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Run as non-root user
RUN useradd --create-home --shell /bin/bash tracelens
WORKDIR /app

COPY backend/requirements.txt ./backend/requirements.txt
RUN pip install --upgrade pip && pip install -r backend/requirements.txt

COPY --chown=tracelens:tracelens backend ./backend
COPY --chown=tracelens:tracelens frontend ./frontend
COPY --chown=tracelens:tracelens .env.example README.md pyproject.toml ./

RUN mkdir -p /app/data && chown -R tracelens:tracelens /app/data

USER tracelens
EXPOSE 8000

# Container binds 0.0.0.0 internally; docker-compose maps strictly to host 127.0.0.1:8000
CMD ["uvicorn", "backend.app.main:app", "--host", "0.0.0.0", "--port", "8000"]
