FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 WLX_DB=/app/data/wolflex.sqlite3
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0 fonts-noto-core tzdata && rm -rf /var/lib/apt/lists/*
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && groupadd --gid 10001 wlx && useradd --uid 10001 --gid 10001 --no-create-home wlx
COPY app.py v9.py policy.json foreign_details.json ./
COPY web ./web
RUN mkdir -p /app/data && chown -R wlx:wlx /app/data
USER 10001:10001
EXPOSE 8000
CMD ["gunicorn", "--preload", "--workers", "2", "--threads", "2", "--bind", "0.0.0.0:8000", "--timeout", "120", "--access-logfile", "-", "--error-logfile", "-", "app:app"]
