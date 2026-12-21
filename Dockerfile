FROM python:3.12-slim

WORKDIR /app
COPY . /app

ENV PORT=8080 \
    DATA_DIR=/app/data \
    PYTHONUNBUFFERED=1

EXPOSE 8080
CMD ["python", "-u", "server.py"]
