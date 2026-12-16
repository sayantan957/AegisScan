"""Standalone database initialization script for AegisScan."""

import os
from app import create_app
from config import INSTANCE_DIR
from database import db


def init_database() -> None:
    """Ensure instance directories exist and create all database tables."""
    os.makedirs(INSTANCE_DIR, exist_ok=True)
    os.makedirs(os.path.join(INSTANCE_DIR, "reports"), exist_ok=True)
    app = create_app()
    with app.app_context():
        db.create_all()
        print(f"Database initialized successfully at: {app.config['SQLALCHEMY_DATABASE_URI']}")


if __name__ == "__main__":
    init_database()
