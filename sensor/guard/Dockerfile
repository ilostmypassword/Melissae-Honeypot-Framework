FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

COPY storage_guard.py file_watch.py /app/

CMD ["python", "/app/storage_guard.py"]
