"""SQLAlchemy database setup for SentinelAI."""

from __future__ import annotations

import os

from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

from backend.app.config import settings

# Resolve the database path so the directory is created relative to project root
_db_url = settings.DATABASE_URL
if _db_url.startswith("sqlite:///./"):
    _project_root = os.path.dirname(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    )
    _relative = _db_url.replace("sqlite:///./", "")
    _abs_path = os.path.join(_project_root, _relative)
    _db_url = f"sqlite:///{_abs_path}"

engine = create_engine(
    _db_url,
    connect_args={"check_same_thread": False} if "sqlite" in _db_url else {},
    pool_pre_ping=True,
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base = declarative_base()


def get_db():
    """FastAPI dependency that yields a DB session and closes it afterward."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def create_tables() -> None:
    """Create all tables defined via Base.metadata, ensuring the DB directory exists."""
    # Ensure the database directory exists for SQLite
    if "sqlite" in settings.DATABASE_URL:
        _project_root = os.path.dirname(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        )
        db_path = settings.DATABASE_URL.replace("sqlite:///./", "")
        db_dir = os.path.dirname(os.path.join(_project_root, db_path))
        os.makedirs(db_dir, exist_ok=True)

    # Import models so they are registered on Base.metadata
    import backend.app.models.models  # noqa: F401

    Base.metadata.create_all(bind=engine)
