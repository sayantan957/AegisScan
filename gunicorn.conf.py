"""Gunicorn configuration for AegisScan production deployment."""

import os

# Bind to localhost behind Nginx/Caddy by default; set AEGIS_BIND=0.0.0.0:5000 inside containers.
bind = os.environ.get("AEGIS_BIND", "127.0.0.1:5000")

# Single gthread worker keeps in-process rate limits and scan worker pool cohesive.
# Scale horizontally behind an external PostgreSQL DB and reverse-proxy rate limiter if needed.
workers = int(os.environ.get("WEB_CONCURRENCY", "1"))
worker_class = "gthread"
threads = int(os.environ.get("GUNICORN_THREADS", "8"))

timeout = int(os.environ.get("GUNICORN_TIMEOUT", "120"))
graceful_timeout = 30
keepalive = 5

accesslog = "-"
errorlog = "-"
loglevel = os.environ.get("GUNICORN_LOG_LEVEL", "info")
