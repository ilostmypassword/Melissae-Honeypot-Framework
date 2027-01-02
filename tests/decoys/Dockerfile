FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1

COPY sensor/daemon/requirements.txt /tmp/
RUN pip install --no-cache-dir -r /tmp/requirements.txt pytest==9.2.0 paramiko pymysql cryptography
