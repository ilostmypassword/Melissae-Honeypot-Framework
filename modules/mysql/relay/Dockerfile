# The system of the server, for the same OpenSSL: visitors can tell one from another
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV OPENSSL_CONF=/usr/lib/relay/openssl.cnf

RUN apt-get update && \
    apt-get install -y --no-install-recommends python3 && \
    rm -rf /var/lib/apt/lists/* && \
    mkdir -p /var/lib/private/mysql /usr/lib/relay && \
    chmod 700 /var/lib/private /usr/lib/relay

COPY modules/shared/company.py modules/shared/decoy_http.py modules/shared/relay.py \
     modules/mysql/relay/server.py modules/mysql/relay/site_data.py modules/mysql/relay/passwords.txt \
     modules/mysql/relay/openssl.cnf modules/mysql/relay/dh.pem /usr/lib/relay/

CMD ["python3", "/usr/lib/relay/server.py"]
