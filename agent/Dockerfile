# syntax=docker/dockerfile:1
# Build stage: resolve Python dependencies into a venv (all ship prebuilt wheels).
FROM python:3.12-slim AS builder
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
# No pip inside the venv: nothing installs into the collector at runtime.
RUN python -m venv --without-pip /opt/venv
COPY requirements.txt .
RUN pip --python /opt/venv/bin/python install -r requirements.txt \
    && find /opt/venv/lib/python3.12/site-packages -type d \( -name tests -o -name test \) -prune -exec rm -rf {} +

# Runtime stage: the host tools the collector calls, the venv, and the code.
FROM python:3.12-slim AS runtime
RUN sed -i 's|http://deb.debian.org|https://deb.debian.org|g' /etc/apt/sources.list.d/debian.sources \
    && apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates systemd util-linux nftables libvirt-clients tcpdump zstd gzip \
    && rm -rf /var/lib/apt/lists/* /usr/share/doc /usr/share/man \
    && pip uninstall -y pip setuptools wheel \
    && rm -rf /usr/local/lib/python3.12/ensurepip /usr/local/lib/python3.12/idlelib \
              /usr/local/lib/python3.12/lib2to3 /usr/local/lib/python3.12/turtledemo
WORKDIR /app
COPY --from=builder /opt/venv /opt/venv
COPY *.py ./
COPY collectors/ collectors/
COPY platforms/ platforms/
COPY routes/ routes/

# Final stage: the runtime filesystem as ONE layer, so what was deleted above is really gone from the image.
FROM scratch
COPY --from=runtime / /
# CD passes the git tag or commit, so the dashboard shows which collector each host runs.
ARG APP_VERSION=0.1.0
ENV APP_VERSION=${APP_VERSION}
ENV PATH=/opt/venv/bin:/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 LANG=C.UTF-8
WORKDIR /app
# No USER on purpose: stopping host processes and containers through the Docker socket needs root.
EXPOSE 20000
CMD ["uvicorn", "collector:app", "--host", "0.0.0.0", "--port", "20000"]
