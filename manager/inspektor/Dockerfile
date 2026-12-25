FROM python:3.11-slim

COPY --from=ghcr.io/astral-sh/uv:0.14 /uv /uvx /bin/

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV UV_COMPILE_BYTECODE=1
ENV UV_PROJECT_ENVIRONMENT=/app/.venv

COPY inspektor/pyproject.toml inspektor/uv.lock ./
RUN uv sync --locked --no-dev --no-install-project

COPY inspektor/inspektor.py inspektor/bedrock_model.py inspektor/retired-models.txt inspektor/tools.py \
     inspektor/skill_catalog.py inspektor/config.yml scripts/trusted_ips.py scripts/changes.py \
     scripts/agent_clues.py ./
COPY inspektor/prompts/ ./prompts/
COPY inspektor/skills/ ./skills/

RUN adduser --disabled-password --gecos "" inspektor \
    && chown -R inspektor:inspektor /app
USER inspektor

EXPOSE 8088

ENTRYPOINT ["uv", "run", "--no-sync", "python", "inspektor.py"]
