# Build stage: install dependencies into a virtualenv
FROM python:3.12-slim-bookworm AS build
WORKDIR /build
RUN python -m venv /venv
COPY requirements.txt .
RUN /venv/bin/pip install --no-cache-dir --upgrade pip && /venv/bin/pip install --no-cache-dir -r requirements.txt \
    && /venv/bin/pip uninstall --yes pip setuptools

# Runtime stage: no build tools, non-root user, read-only friendly
FROM python:3.12-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PATH="/venv/bin:$PATH" DATABASE_PATH=/data/incidents.db
# Apply Debian security fixes released after the base image was built, then remove the
# pip/setuptools bundled with the base image: the app never installs packages at runtime.
RUN apt-get update && apt-get upgrade --yes --no-install-recommends \
    && rm -rf /var/lib/apt/lists/* \
    && python -m pip uninstall --yes pip setuptools \
    && useradd --create-home --uid 10001 app && mkdir /data && chown app:app /data
COPY --from=build /venv /venv
WORKDIR /srv
COPY app ./app
USER app
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health').status==200 else 1)"
CMD ["uvicorn", "app.asgi:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]
