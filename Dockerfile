# GUARD Runtime — Production Dockerfile
# Runs the FastAPI server as a non-root user.
#
# Build:
#   docker build -t guard-runtime .
#
# Run:
#   docker run -e GUARD_API_KEY=<your-key> \
#              -e GUARD_DB_PATH=/data/audit.db \
#              -v guard_data:/data \
#              -p 8421:8421 \
#              guard-runtime

FROM python:3.12-slim

LABEL org.opencontainers.image.title="GUARD Runtime"
LABEL org.opencontainers.image.description="Agent Runtime Governance — safety layer for AI agents"

# Install system deps (minimal)
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy and install dependencies first (cache layer)
COPY guard/setup.py ./setup.py
COPY guard/ ./guard/

RUN pip install --no-cache-dir -e .

# Copy dashboard
COPY dashboard/ ./dashboard/

# Create non-root user
RUN useradd -m -u 1000 -s /bin/bash guard \
    && mkdir -p /data /home/guard/.guard \
    && chown -R guard:guard /app /data /home/guard

USER guard

# Environment defaults (overridable at runtime)
ENV GUARD_HOST=0.0.0.0 \
    GUARD_PORT=8421 \
    GUARD_LOG_LEVEL=info \
    GUARD_DB_PATH=/data/audit.db \
    GUARD_RATE_LIMIT=120

EXPOSE 8421

VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=10s --start-period=10s --retries=3 \
    CMD curl -sf http://127.0.0.1:8421/health || exit 1

CMD ["python3", "-m", "guard.api.server"]
