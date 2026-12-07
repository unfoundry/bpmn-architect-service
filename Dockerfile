# ==============================================================================
# BPMN Architect Service - Multi-Stage Minimal Alpine Image
# ==============================================================================

# Stage 1: Build virtual environment with compiled wheels
FROM python:3.12-alpine AS builder

WORKDIR /build

RUN apk add --no-cache build-base libffi-dev

COPY requirements.txt .
RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir --upgrade pip \
    && /opt/venv/bin/pip install --no-cache-dir -r requirements.txt

# Stage 2: Minimal runtime image
FROM python:3.12-alpine AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    SERVICE_HOST=0.0.0.0 \
    SERVICE_PORT=8002

WORKDIR /app

# Copy prebuilt virtual environment
COPY --from=builder /opt/venv /opt/venv

# Copy application source
COPY . .

# Create non-root user and persistent data directories
RUN addgroup -S appgroup && adduser -S appuser -G appgroup \
    && mkdir -p /data/diagram_storage /data/db \
    && chown -R appuser:appgroup /app /data

USER appuser

EXPOSE 8002

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8002/health', timeout=3)" || exit 1

CMD ["sh", "-c", "exec uvicorn main:app --host ${SERVICE_HOST} --port ${SERVICE_PORT} ${SERVICE_ROOT_PATH:+--root-path $SERVICE_ROOT_PATH}"]

