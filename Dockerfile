# Stage 1: Build React/Vite dashboard
FROM node:22-slim AS dashboard-builder
WORKDIR /app/dashboard
COPY dashboard/package*.json ./
RUN npm ci
COPY dashboard/ ./
RUN npm run build

# Stage 2: Python 3.12 slim runtime serving API + static dashboard/dist
FROM python:3.12-slim AS runtime
WORKDIR /app

COPY README.md ./README.md
COPY agent/pyproject.toml agent/README.md* ./agent/
COPY agent/noctua ./agent/noctua
RUN pip install --no-cache-dir ./agent

COPY policy.yaml ./policy.yaml
COPY trap-pack-results ./trap-pack-results
COPY --from=dashboard-builder /app/dashboard/dist ./dashboard/dist

ENV NOCTUA_MODE=sim \
    NOCTUA_PUBLIC_DEMO=1 \
    NOCTUA_TIME_COMPRESSION=30.0 \
    AUDIT_LOG_PATH=/tmp/noctua_audit.jsonl \
    PORT=8000

EXPOSE 8000

CMD ["sh", "-c", "uvicorn noctua.api:create_app --factory --host 0.0.0.0 --port ${PORT:-8000}"]
