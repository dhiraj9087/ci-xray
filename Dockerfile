# The API image. (Scanners have their own image: sandbox/Dockerfile.)
FROM python:3.13-slim-bookworm

# uv installs the exact dependency versions from uv.lock.
COPY --from=ghcr.io/astral-sh/uv@sha256:9e1afff0fa28872489c48436636abdb8b81f1a7cb4ad2052e73cb28b834f0027 /uv /bin/uv
# git: the API resolves a repo's current commit with `git ls-remote` before queueing.
RUN apt-get update \
 && apt-get install -y --no-install-recommends git \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PROJECT_ENVIRONMENT=/app/.venv
# Dependencies first, so code changes don't reinstall everything.
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev --no-install-project
COPY src ./src
COPY rules ./rules
COPY migrations ./migrations
COPY alembic.ini ./
RUN uv sync --frozen --no-dev

ENV PATH="/app/.venv/bin:$PATH"
USER 65534:65534
EXPOSE 8000
# --proxy-headers: behind a Cloudflare tunnel, read the https:// address visitors used.
# Trusting every forwarder is safe only because compose publishes the port on
# 127.0.0.1: nothing but this machine (the tunnel) can reach it.
CMD ["uvicorn", "ci_xray.api:app", "--host", "0.0.0.0", "--port", "8000", \
     "--proxy-headers", "--forwarded-allow-ips", "*"]
