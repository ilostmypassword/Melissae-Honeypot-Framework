FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

COPY modules/web/server/server.py /app/server.py

USER 65534

EXPOSE 8080

CMD ["python3", "/app/server.py"]
