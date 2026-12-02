# Stage 1: build the Python packages.
FROM python:3.12-slim AS build
COPY requirements.txt /tmp/requirements.txt
RUN python -m venv /venv && /venv/bin/pip install --no-cache-dir --retries 5 --timeout 60 -r /tmp/requirements.txt

# Stage 2: the collector and the host tools it runs.
FROM python:3.12-slim
RUN sed -i 's|http://deb.debian.org|https://deb.debian.org|g' /etc/apt/sources.list.d/debian.sources \
    && apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates systemd util-linux nftables libvirt-clients tcpdump zstd gzip \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /venv /venv

WORKDIR /app
ENV PATH=/venv/bin:$PATH PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
COPY collector.py pcap.py trim.py heartbeat.py ./
EXPOSE 20000
CMD ["uvicorn", "collector:app", "--host", "0.0.0.0", "--port", "20000"]
