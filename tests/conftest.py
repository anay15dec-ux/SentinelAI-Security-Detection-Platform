"""Global pytest fixtures and test configuration for SentinelAI."""

from __future__ import annotations

import os
import sys
import pytest
from sqlalchemy import create_engine
from sqlalchemy.pool import StaticPool
from sqlalchemy.orm import sessionmaker
from fastapi.testclient import TestClient

# Ensure project root is in sys.path
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from backend.app.database import Base, get_db
from backend.app.main import app


@pytest.fixture(scope="session")
def test_db_engine():
    """Create in-memory SQLite engine with StaticPool so all connections share the same memory DB."""
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    yield engine
    Base.metadata.drop_all(bind=engine)


@pytest.fixture
def db_session(test_db_engine):
    """Provide a transactional in-memory database session for testing."""
    connection = test_db_engine.connect()
    transaction = connection.begin()
    SessionTesting = sessionmaker(autocommit=False, autoflush=False, bind=connection)
    session = SessionTesting()

    yield session

    session.close()
    transaction.rollback()
    connection.close()


@pytest.fixture
def client(test_db_engine):
    """FastAPI TestClient with overridden database session."""
    SessionTesting = sessionmaker(autocommit=False, autoflush=False, bind=test_db_engine)

    def override_get_db():
        db = SessionTesting()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as c:
        yield c
    app.dependency_overrides.clear()


@pytest.fixture
def sample_legitimate_email():
    return {
        "sender": "colleague@university.edu",
        "receiver": "student@university.edu",
        "subject": "CS401 Lecture notes and lab schedule",
        "body": "Hi class, please find the lecture notes for today's operating systems seminar on the course portal.",
        "raw_headers": "From: Professor <colleague@university.edu>\nTo: student@university.edu\nMessage-ID: <course123@university.edu>\nAuthentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass",
    }


@pytest.fixture
def sample_phishing_email():
    return {
        "sender": "security@paypa1-update.tk",
        "receiver": "victim@example.com",
        "subject": "URGENT: Your account has been suspended",
        "body": "Dear valued customer, your access was restricted. Click here to confirm identity: http://paypa1-secure-login.tk/verify?id=994",
        "raw_headers": "From: Security <security@paypa1-update.tk>\nReply-To: attacker@russian-host.ru\nAuthentication-Results: mx.google.com; spf=fail; dkim=fail; dmarc=fail\nMessage-ID: <fake994@paypa1>",
    }
