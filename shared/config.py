"""
Central configuration. Loads .env once and exposes settings to all bots.

Every other module imports `settings` from here instead of reading os.environ
directly. Makes it easy to swap config sources (env, vault, etc.) later.
"""
from __future__ import annotations

import os
from pathlib import Path
from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_ROOT / ".env")


def _int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


class Settings:
    # ---- LLM ----
    GEMINI_API_KEY: str = os.getenv("GEMINI_API_KEY", "")
    GEMINI_MODEL: str = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")

    # ---- Threat intel ----
    VIRUSTOTAL_API_KEY: str = os.getenv("VIRUSTOTAL_API_KEY", "")
    ABUSEIPDB_API_KEY: str = os.getenv("ABUSEIPDB_API_KEY", "")
    OTX_API_KEY: str = os.getenv("OTX_API_KEY", "")

    # ---- Behavior ----
    ENRICHMENT_TIMEOUT_SECONDS: int = _int("ENRICHMENT_TIMEOUT_SECONDS", 15)
    LOG_LEVEL: str = os.getenv("LOG_LEVEL", "INFO")

    # ---- Central server ----
    CENTRAL_SERVER_HOST: str = os.getenv("CENTRAL_SERVER_HOST", "0.0.0.0")
    CENTRAL_SERVER_PORT: int = _int("CENTRAL_SERVER_PORT", 8080)
    AGENT_AUTH_TOKEN: str = os.getenv("AGENT_AUTH_TOKEN", "")
    JOB_EXPIRY_SECONDS: int = _int("JOB_EXPIRY_SECONDS", 600)
    AGENT_OFFLINE_AFTER_SECONDS: int = _int("AGENT_OFFLINE_AFTER_SECONDS", 60)
    CENTRAL_DB_PATH: str = os.getenv("CENTRAL_DB_PATH", "central_server.db")

    # ---- Endpoint agent ----
    CENTRAL_SERVER_URL: str = os.getenv("CENTRAL_SERVER_URL", "http://127.0.0.1:8080")
    AGENT_POLL_INTERVAL: int = _int("AGENT_POLL_INTERVAL", 5)
    AGENT_ID: str = os.getenv("AGENT_ID", "")

    # ---- Forensic tool paths (on the agent machine) ----
    VOLATILITY_BINARY: str = os.getenv("VOLATILITY_BINARY", "vol")
    GHIDRA_HEADLESS: str = os.getenv("GHIDRA_HEADLESS", "")
    SAMPLE_MEMORY_DUMP: str = os.getenv("SAMPLE_MEMORY_DUMP", "")
    SAMPLE_BINARY: str = os.getenv("SAMPLE_BINARY", "")

    def missing_required_keys(self) -> list[str]:
        missing = []
        if not self.GEMINI_API_KEY:
            missing.append("GEMINI_API_KEY")
        return missing

    def enricher_status(self) -> dict[str, bool]:
        return {
            "virustotal": bool(self.VIRUSTOTAL_API_KEY),
            "abuseipdb": bool(self.ABUSEIPDB_API_KEY),
            "otx": bool(self.OTX_API_KEY),
        }


settings = Settings()
