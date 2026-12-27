FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

RUN mkdir -p /var/lib/private/mcp /usr/lib/mcp && \
    chmod 700 /var/lib/private /usr/lib/mcp

COPY modules/shared/company.py modules/shared/decoy_http.py modules/mcp/server/server.py /usr/lib/mcp/
RUN chmod 600 /usr/lib/mcp/*.py

EXPOSE 8000

CMD ["python3", "/usr/lib/mcp/server.py"]
