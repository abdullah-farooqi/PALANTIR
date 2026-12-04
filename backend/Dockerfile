# Build stage: resolve dependencies into a venv. Every dependency ships a prebuilt
# wheel, so no compiler or libpq headers are needed (psycopg[binary] bundles libpq).
FROM python:3.12-slim AS builder
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN python -m venv /opt/venv
COPY requirements.txt .
RUN /opt/venv/bin/pip install --retries 5 --timeout 60 -r requirements.txt

# Runtime stage: the venv and the application, nothing else.
FROM python:3.12-slim
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONPATH=/app \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1
# tshark reads TLS server hellos, certificates and QUIC that the Python parser does not; the analysis worker runs it.
RUN apt-get update && apt-get install -y --no-install-recommends tshark \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=builder /opt/venv /opt/venv
COPY . .

EXPOSE 8000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
