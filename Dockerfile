# syntax=docker/dockerfile:1.7

FROM python:3.12-slim AS base
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1
RUN useradd --system --uid 10001 --create-home kestrel
WORKDIR /app

# Resolve and install dependencies plus the package into an isolated prefix.
FROM base AS build
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --prefix=/install .

# Default target: what `docker compose up` runs. No compiler, no test tooling, non-root.
FROM base AS runtime
COPY --from=build /install /usr/local
USER kestrel
EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=4s --start-period=20s --retries=6 \
    CMD ["python", "-c", "import sys, urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/readyz', timeout=3).status == 200 else 1)"]
CMD ["kestrel", "serve", "--host", "0.0.0.0", "--port", "8000"]

# `docker compose --profile test run --rm test` builds this target.
FROM base AS dev
COPY --chown=kestrel:kestrel pyproject.toml README.md ./
COPY --chown=kestrel:kestrel src ./src
COPY --chown=kestrel:kestrel tests ./tests
RUN pip install -e ".[dev]"
USER kestrel
CMD ["pytest", "-p", "no:cacheprovider"]
