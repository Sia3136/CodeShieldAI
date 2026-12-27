# syntax=docker/dockerfile:1
FROM python:3.11-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    GIT_TERMINAL_PROMPT=0 \
    GIT_LFS_SKIP_SMUDGE=1

RUN apt-get update && apt-get install -y --no-install-recommends \
        git \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -r codeshield && useradd -r -g codeshield -m -d /home/codeshield codeshield

WORKDIR /app

# Install offline CLI + deterministic AST parsers (lightweight <250 MB; ONNX models mounted optionally at /app/models)
COPY pyproject.toml LICENSE README.md ./
COPY codeshield ./codeshield
RUN pip install --no-cache-dir . \
        tree-sitter tree-sitter-c tree-sitter-cpp tree-sitter-java tree-sitter-go tree-sitter-rust

# Optional backend target for Fly.io / self-hosted docker-compose
FROM base AS backend
ENV PYTHONPATH=/app/backend:/app
COPY backend/requirements.txt ./backend/requirements.txt
RUN pip install --no-cache-dir \
        fastapi "uvicorn[standard]" pydantic python-dotenv certifi pymongo bcrypt "python-jose[cryptography]" \
        gitpython requests email-validator python-multipart httpx PyGithub SQLAlchemy psycopg2-binary
COPY backend ./backend
COPY config ./config
RUN mkdir -p /app/data /app/models /tmp/codeshield_clones \
    && chown -R codeshield:codeshield /app /tmp/codeshield_clones
USER codeshield
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=4)" || exit 1
CMD ["uvicorn", "backend.app:app", "--host", "0.0.0.0", "--port", "8000"]

# Default target: CLI scanner for `docker run --rm -v $PWD:/repo ghcr.io/sia3136/codeshield scan --repo /repo --all`
FROM base AS cli
COPY config ./config
RUN mkdir -p /app/data /app/models /repo && chown -R codeshield:codeshield /app /repo
USER codeshield
ENTRYPOINT ["python", "-m", "codeshield"]
CMD ["scan", "--repo", "/repo", "--all", "--skip-tests", "--skip-examples"]
