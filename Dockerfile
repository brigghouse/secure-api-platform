# Base image pinned by digest (Dependabot keeps it current), so a re-pushed tag cannot
# change what we build on.
ARG PYTHON_IMAGE=python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

# Build stage: install the hash-locked dependencies into a virtualenv
FROM ${PYTHON_IMAGE} AS build
WORKDIR /build
RUN python -m venv /venv
COPY requirements.txt .
# --require-hashes: every package, including transitive ones, must match the lock file.
RUN /venv/bin/pip install --no-cache-dir --require-hashes -r requirements.txt \
    && /venv/bin/pip uninstall --yes pip

# Runtime stage: no build tools, non-root user, read-only friendly
FROM ${PYTHON_IMAGE}
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PATH="/venv/bin:$PATH" DATABASE_PATH=/data/incidents.db
# Apply Debian security fixes released after the base image was built, then remove the
# pip/setuptools bundled with the base image: the app never installs packages at runtime.
RUN apt-get update && apt-get upgrade --yes --no-install-recommends \
    && rm -rf /var/lib/apt/lists/* \
    && python -m pip uninstall --yes pip setuptools \
    && useradd --create-home --uid 10001 app && mkdir /data && chown app:app /data
COPY --from=build /venv /venv
LABEL org.opencontainers.image.source="https://github.com/brigghouse/secure-api-platform" \
      org.opencontainers.image.licenses="MIT"
WORKDIR /srv
COPY app ./app
USER 10001
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health').status==200 else 1)"
CMD ["python", "-m", "app"]
