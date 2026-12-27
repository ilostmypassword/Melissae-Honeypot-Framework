FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

RUN mkdir -p /var/lib/private/redis /usr/lib/relay && \
    chmod 700 /var/lib/private /usr/lib/relay

COPY modules/shared/company.py modules/shared/decoy_http.py modules/shared/relay.py \
     modules/redis/relay/server.py /usr/lib/relay/

CMD ["python3", "/usr/lib/relay/server.py"]
