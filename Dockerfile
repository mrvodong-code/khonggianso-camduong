FROM python:3.12-alpine

RUN apk upgrade --no-cache && \
    python -c "import hashlib, sqlite3; assert len(hashlib.scrypt(b'x', salt=b'y', n=16384, r=8, p=1, dklen=32)) == 32; print('SQLite:', sqlite3.sqlite_version)"

WORKDIR /app
COPY . /app

ENV PORT=8080 \
    DATA_DIR=/app/data \
    PYTHONUNBUFFERED=1

EXPOSE 8080
CMD ["python", "-u", "server.py"]
