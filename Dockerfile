# Xsscaner - XSS Vulnerability Scanner
# Production Docker Image (multi-stage)

# --- Stage 1: Builder ---
FROM docker.m.daocloud.io/python:3.9-slim AS builder

WORKDIR /build

RUN pip config set global.index-url https://pypi.tuna.tsinghua.edu.cn/simple && \
    pip config set global.trusted-host pypi.tuna.tsinghua.edu.cn

COPY requirements_docker.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements_docker.txt

# --- Stage 2: Runtime ---
FROM docker.m.daocloud.io/python:3.9-slim

LABEL maintainer="Xsscaner"
LABEL description="XSS Vulnerability Scanner — XSStrike + Dalfox Integration"
LABEL version="1.0.0"

WORKDIR /app

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    DEBIAN_FRONTEND=noninteractive

# Minimal runtime deps
RUN apt-get update && apt-get install -y --no-install-recommends \
        curl \
    && rm -rf /var/lib/apt/lists/*

# Copy Python packages from builder
COPY --from=builder /install /usr/local

# Copy application
COPY . .

# Set permissions
RUN chmod +x dalfox/dalfox 2>/dev/null; \
    mkdir -p scan_results logs

# Non-root user
RUN groupadd -r xsscaner && \
    useradd -r -g xsscaner -d /app -s /bin/bash xsscaner && \
    chown -R xsscaner:xsscaner /app
USER xsscaner

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=10s --start-period=15s --retries=3 \
    CMD curl -f http://localhost:8000/health || exit 1

CMD ["python", "api_server.py"]
