FROM python:3.11-slim

RUN useradd -m -s /bin/bash modbus && \
    mkdir -p /host-logs/modbus

COPY modules/modbus/server/server.py /opt/modbus/server.py
RUN chmod 755 /opt/modbus/server.py

EXPOSE 502

WORKDIR /opt/modbus
CMD ["python", "server.py"]
