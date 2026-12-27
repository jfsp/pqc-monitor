# PQC-Monitor — Dockerfile
# SPDX-License-Identifier: GPL-3.0-or-later
# AI-assisted development: portions generated with Claude (Anthropic)
#
# Build:  docker build -t pqc-monitor .
# Run:    docker run -p 127.0.0.1:5000:5000 -e PQC_SECRET_KEY=<random> \
#             -v $(pwd)/data:/app/data -v $(pwd)/config:/app/config pqc-monitor
#         (needs config/config.yaml: copy config.yaml.example)
# Seed:   docker run pqc-monitor python3 tests/seed_demo_data.py

FROM python:3.12-slim

LABEL maintainer="PQC-Monitor Contributors"
LABEL description="Post-Quantum Cryptography Readiness Monitor"
LABEL license="GPL-3.0-or-later"

# dnsutils: dig / nslookup for troubleshooting DNS inside the container
RUN apt-get update && apt-get install -y --no-install-recommends \
    dnsutils \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Create data dirs
RUN mkdir -p data/scans data/trends

# Expose dashboard port
EXPOSE 5000

ENV PYTHONUNBUFFERED=1

# One worker: the login rate limit is kept in memory per process.
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "1", "--threads", "4", \
     "--timeout", "120", "--access-logfile", "-", "app_factory:create_app()"]
