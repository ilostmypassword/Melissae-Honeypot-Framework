FROM python:3.11-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

RUN pip install --no-cache-dir flask flask-cors pymongo gunicorn pyyaml

RUN adduser --disabled-password --gecos "" apiuser

COPY api/api.py /app/api.py
COPY scripts/melissae_config.py /app/melissae_config.py
COPY scripts/mql.py /app/mql.py
COPY scripts/rule_engine.py /app/rule_engine.py
COPY scripts/trusted_ips.py /app/trusted_ips.py
COPY scripts/api_tokens.py /app/api_tokens.py
COPY scripts/changes.py /app/changes.py
COPY scripts/agent_clues.py /app/agent_clues.py
COPY inspektor/skill_catalog.py /app/skill_catalog.py

RUN chown -R apiuser:apiuser /app && chmod -R a+rX /app
USER apiuser

EXPOSE 5000

CMD ["gunicorn", "-b", "0.0.0.0:5000", \
     "--worker-class", "gthread", \
     "--workers", "2", \
     "--threads", "8", \
     "--timeout", "210", \
     "--graceful-timeout", "30", \
     "--keep-alive", "5", \
     "api:app"]
