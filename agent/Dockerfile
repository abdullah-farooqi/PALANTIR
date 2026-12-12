# Build stage: resolve Python dependencies into a venv (all ship prebuilt wheels).
FROM python:3.12-slim AS builder
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
# No pip inside the venv: nothing installs into the collector at runtime.
RUN python -m venv --without-pip /opt/venv
COPY requirements.txt .
RUN pip --python /opt/venv/bin/python install -r requirements.txt

# Runtime stage: the host tools the collector calls, the venv, and the code.
FROM python:3.12-slim
RUN sed -i 's|http://deb.debian.org|https://deb.debian.org|g' /etc/apt/sources.list.d/debian.sources \
    && apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates systemd util-linux nftables libvirt-clients tcpdump zstd gzip \
    && rm -rf /var/lib/apt/lists/*

ENV PATH=/opt/venv/bin:$PATH PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY --from=builder /opt/venv /opt/venv
COPY *.py ./
COPY collectors/ collectors/
COPY routes/ routes/
# No USER on purpose: stopping host processes and containers through the Docker socket needs root.
EXPOSE 20000
CMD ["uvicorn", "collector:app", "--host", "0.0.0.0", "--port", "20000"]
