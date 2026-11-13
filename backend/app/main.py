"""SentinelAI FastAPI application entry point."""

from __future__ import annotations

import os
from contextlib import asynccontextmanager

try:
    import certifi
    if not os.environ.get("SSL_CERT_FILE"):
        os.environ["SSL_CERT_FILE"] = certifi.where()
    if not os.environ.get("REQUESTS_CA_BUNDLE"):
        os.environ["REQUESTS_CA_BUNDLE"] = certifi.where()
except Exception:
    pass

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, RedirectResponse

from backend.app.config import settings
from backend.app.database import create_tables
from backend.app.utils.logger import get_logger

# Import all API routers
from backend.app.api.health import router as health_router
from backend.app.api.email_routes import router as email_router
from backend.app.api.url_routes import router as url_router
from backend.app.api.header_routes import router as header_router
from backend.app.api.gmail_routes import router as gmail_router
from backend.app.api.network_routes import router as network_router
from backend.app.api.website_routes import router as website_router
from backend.app.api.vuln_routes import router as vuln_router
from backend.app.api.dashboard_routes import router as dashboard_router

logger = get_logger("sentinel.main")


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Lifecycle event handler: initializes tables and directories on startup."""
    logger.info("Initializing SentinelAI application...")

    # Ensure logs directory exists
    os.makedirs(os.path.dirname(settings.LOG_FILE) or "./logs", exist_ok=True)
    os.makedirs(settings.PCAP_OUTPUT_DIR or "./logs", exist_ok=True)

    # Create all DB tables
    try:
        create_tables()
        logger.info("Database tables verified/created successfully.")
    except Exception as e:
        logger.error(f"Error creating database tables: {e}", exc_info=True)

    yield

    logger.info("Shutting down SentinelAI application...")


app = FastAPI(
    title="SentinelAI – Threat Detection Platform",
    description=(
        "Centralized cybersecurity platform that detects phishing emails, spam, "
        "malicious URLs, email spoofing, suspicious websites, network anomalies, "
        "and SQL injection indicators on authorized targets."
    ),
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)

# CORS configuration
origins = settings.cors_origins_list or ["http://localhost:5173", "http://127.0.0.1:5173"]
# Ensure standard extension protocols and local dev are covered
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"] if settings.APP_DEBUG else origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Register routers under /api
app.include_router(health_router, prefix="/api")
app.include_router(email_router, prefix="/api")
app.include_router(url_router, prefix="/api")
app.include_router(header_router, prefix="/api")
app.include_router(gmail_router, prefix="/api")
app.include_router(network_router, prefix="/api")
app.include_router(website_router, prefix="/api")
app.include_router(vuln_router, prefix="/api")
app.include_router(dashboard_router, prefix="/api")


@app.get("/", include_in_schema=False)
def root():
    """Redirect root path to interactive Swagger API documentation."""
    return RedirectResponse(url="/docs")


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    """Catch unhandled exceptions and return structured JSON."""
    logger.error(f"Unhandled error on {request.method} {request.url.path}: {exc}", exc_info=True)
    return JSONResponse(
        status_code=500,
        content={"detail": "An internal server error occurred.", "error": str(exc)},
    )
