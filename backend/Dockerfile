# syntax=docker/dockerfile:1
# Build stage: resolve dependencies into a venv. Every dependency ships a prebuilt wheel, so no compiler or libpq
# headers are needed (psycopg[binary] bundles libpq). The venv has no pip: nothing installs into the running image.
FROM python:3.12-slim AS builder
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN python -m venv --without-pip /opt/venv
COPY requirements.txt constraints.txt ./
# zstandard ships its compiled backend twice; the C one is used whenever it exists.
RUN pip --python /opt/venv/bin/python install --retries 5 --timeout 60 -r requirements.txt \
    && cd /opt/venv/lib/python3.12/site-packages \
    && rm -f zstandard/_cffi*.so \
    && find . -type d \( -name tests -o -name test \) -prune -exec rm -rf {} + \
    && /opt/venv/bin/python -c "import zstandard; assert zstandard.backend == 'cext', zstandard.backend; import reportlab.platypus"

# Test stage (not part of the default build): the same venv plus pytest, for `docker build --target test`.
FROM builder AS test-deps
COPY requirements-dev.txt requirements.txt constraints.txt ./
RUN pip --python /opt/venv/bin/python install -r requirements-dev.txt

# Runtime stage: the venv, tshark and the application.
FROM python:3.12-slim AS runtime
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONPATH=/app \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1
# tshark reads TLS server hellos, certificates and QUIC that the Python parser does not; the analysis worker runs it.
# The image only runs the app: no pip, no installer tooling, no IDE or 2to3 from the Python base.
RUN apt-get update && apt-get install -y --no-install-recommends tshark \
    && rm -rf /var/lib/apt/lists/* /usr/share/doc /usr/share/man \
    && pip uninstall -y pip setuptools wheel \
    && rm -rf /usr/local/lib/python3.12/ensurepip /usr/local/lib/python3.12/idlelib \
              /usr/local/lib/python3.12/lib2to3 /usr/local/lib/python3.12/turtledemo
WORKDIR /app
COPY --from=builder /opt/venv /opt/venv
COPY . .

FROM runtime AS test
COPY --from=test-deps /opt/venv /opt/venv
# The final stage's CMD is not inherited here; CI starts the API from this image.
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]

# Final stage: the runtime filesystem as ONE layer. Files deleted above (pip, apt lists) are gone from the image
# instead of staying hidden inside the base layers.
FROM scratch
COPY --from=runtime / /
ENV PATH=/opt/venv/bin:/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin \
    PYTHONPATH=/app \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    LANG=C.UTF-8
WORKDIR /app
EXPOSE 8000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
