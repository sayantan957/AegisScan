"""Production WSGI entrypoint for AegisScan (Gunicorn / Waitress)."""

from app import create_app
from config import get_config_from_env

app = create_app(get_config_from_env())
